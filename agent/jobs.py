# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Destination-side job queue, operator CLI and worker. Only rpc() is exposed through MCP."""

import argparse
import base64
import errno
from contextlib import ExitStack, closing, contextmanager, suppress
from contextvars import ContextVar
from concurrent.futures import ThreadPoolExecutor
import io
import json
import math
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import time
from threading import Event, Thread
from tempfile import TemporaryFile
from uuid import UUID, uuid4

WINDOWS = sys.platform == "win32"
ROOT = (Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "Vincula-Jobs" if WINDOWS
        else Path.home() / ".local/share/vincula-jobs")
DATABASE = ROOT / "jobs.sqlite3"
TAIL_BYTES = 4096
NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}")
BATCH_LIMIT = 12
PAGE_LIMIT = 50
SUMMARY = "id, program, state, exit_code, created, finished"
ACTIVE = ("pending", "queued", "running", "stopping")
LAUNCH_ACK_BYTES = 8192
_EXPECTED_CORE_STATE = ContextVar("expected_core_state_id", default=None)

def load_adapter(name):
    # The SSH entry point runs with Python -I, so load the installed adapter by absolute path.
    spec = spec_from_file_location(name, Path(__file__).resolve().with_name(f"{name}.py"))
    module = module_from_spec(spec)
    previous = sys.modules.get(name)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
        raise
    return module


files = load_adapter("vincula_files")
capabilities = load_adapter("vincula_capabilities")
plan_journal = load_adapter("plan_journal")
wire_framing = load_adapter("wire_framing")
resource_policy = load_adapter("resource_policy")
worker_resources = load_adapter("worker_resources")
direct_execution = load_adapter("direct_execution")
execution_plans = load_adapter("execution_plans")
transfer_state = load_adapter("transfer_state")
transfer_storage = load_adapter("transfer_storage")
transfer_wire = load_adapter("transfer_wire")
large_transfer_plans = load_adapter("large_transfer_plans")
node_registry = load_adapter("node_registry")
large_copy_state = load_adapter("large_copy_state")
large_copy_runtime = load_adapter("large_copy_runtime")
copy_endpoint_bindings = load_adapter("copy_endpoint_bindings")
large_files = load_adapter("large_files")
copy_endpoint_runtime = load_adapter("copy_endpoint_runtime")
node_ssh = load_adapter("node_ssh")
copy_io_state = load_adapter("copy_io_state")
copy_io_exchange = load_adapter("copy_io_exchange")
copy_transport = load_adapter("copy_transport")
copy_flow = load_adapter("copy_flow")
copy_controller = load_adapter("copy_controller")
copy_io_worker = load_adapter("copy_io_worker")
copy_runtime_api = load_adapter("copy_runtime_api")

LAUNCH_PROTOCOL_VERSION = 1
WORKER_SCHEMA = """
CREATE TABLE IF NOT EXISTS worker_launches(
    id TEXT PRIMARY KEY, generation TEXT NOT NULL, cleanup_nonce TEXT NOT NULL,
    launch_possible INTEGER NOT NULL CHECK(launch_possible IN (0,1))
);
"""


# Compatibility barrier, not a security boundary against owner-controlled SQL.
# New request_stop creates/consumes a permit inside its hook transaction. Old
# in-memory dispatchers cannot silently cancel a current protocol file job.
FILE_STOP_SCHEMA = """
CREATE TABLE IF NOT EXISTS file_job_stop_permits(
    job_id TEXT NOT NULL, from_state TEXT NOT NULL, to_state TEXT NOT NULL,
    PRIMARY KEY(job_id,from_state,to_state),
    CHECK((from_state IN ('pending','queued') AND to_state='cancelled')
          OR (from_state='running' AND to_state='stopping'))
);
CREATE TRIGGER IF NOT EXISTS file_job_stop_compatibility
BEFORE UPDATE OF state ON jobs
WHEN OLD.program='@file-v2' AND
     ((OLD.state IN ('pending','queued') AND NEW.state='cancelled')
      OR (OLD.state='running' AND NEW.state='stopping'))
BEGIN
    SELECT CASE WHEN NOT EXISTS(
        SELECT 1 FROM file_job_stop_permits WHERE job_id=OLD.id
        AND from_state=OLD.state AND to_state=NEW.state
    ) THEN RAISE(ABORT,'File job Stop requires current protocol hooks') END;
    DELETE FROM file_job_stop_permits WHERE job_id=OLD.id
        AND from_state=OLD.state AND to_state=NEW.state;
END;
"""


class _LocalRuntime:
    def __getattr__(self, name):
        # runpy-based private workers need not register their module name.
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


LOCAL_RUNTIME = _LocalRuntime()


HELPERS = ("vincula_files.py", "vincula_capabilities.py", "plan_journal.py", "wire_framing.py",
                 "direct_execution.py", "resource_policy.py", "worker_resources.py", "execution_plans.py", "jobs.py",
                 "transfer_state.py", "transfer_storage.py", "transfer_wire.py", "large_transfer_plans.py", "large_files.py",
                 "node_registry.py", "large_copy_state.py", "large_copy_runtime.py",
                 "copy_endpoint_bindings.py", "copy_endpoint_runtime.py", "node_ssh.py",
                 "copy_io_state.py", "copy_io_exchange.py", "copy_transport.py", "copy_flow.py",
                 "copy_controller.py", "copy_io_worker.py", "copy_runtime_api.py")


def schema_scripts():
    """The one shared schema source for legacy initialization and fresh setup."""
    return ("""
            CREATE TABLE IF NOT EXISTS policy(mode TEXT NOT NULL);
            INSERT INTO policy SELECT 'ask' WHERE NOT EXISTS (SELECT 1 FROM policy);
            CREATE TABLE IF NOT EXISTS programs(name TEXT PRIMARY KEY, argv TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(
                id TEXT PRIMARY KEY, program TEXT NOT NULL, argv TEXT NOT NULL,
                state TEXT NOT NULL, exit_code INTEGER, created REAL NOT NULL, finished REAL
            );
            CREATE TABLE IF NOT EXISTS batches(
                id TEXT PRIMARY KEY, request TEXT NOT NULL, plan TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS worker_environment(
                id INTEGER PRIMARY KEY CHECK (id=1), path TEXT NOT NULL, pathext TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shell_sessions(
                id TEXT PRIMARY KEY, created REAL NOT NULL, closed REAL
            );
            CREATE TABLE IF NOT EXISTS shell_entries(
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, job_id TEXT NOT NULL UNIQUE
            );
            CREATE INDEX IF NOT EXISTS shell_history ON shell_entries(session_id,sequence);
        """,
        files.SCHEMA, capabilities.SCHEMA, plan_journal.SCHEMA, direct_execution.SCHEMA, resource_policy.SCHEMA, WORKER_SCHEMA, transfer_state.SCHEMA, large_files.SCHEMA, FILE_STOP_SCHEMA, large_copy_state.SCHEMA, copy_endpoint_bindings.SCHEMA, copy_io_state.SCHEMA)


def schema_statements():
    """Split trusted SQLite DDL, retaining trigger bodies and quoted semicolons."""
    for script in schema_scripts():
        pending = ''
        for character in script:
            pending += character
            if character == ';' and sqlite3.complete_statement(pending):
                yield pending
                pending = ''
        if pending.strip():
            raise ValueError('Incomplete trusted runtime schema statement.')


def _schema_authorizer(action, *_details):
    return sqlite3.SQLITE_DENY if action in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT) else sqlite3.SQLITE_OK


def initialize_schema(database, *, state_id=None):
    """Apply the schema atomically; an explicit UUID requires an empty database."""
    if state_id is not None and (type(state_id) is not str or str(UUID(state_id)) != state_id):
        raise ValueError("Use a canonical fresh runtime state UUID.")
    with closing(sqlite3.connect(database)) as db, db:
        # A separate commit per DDL statement makes initialization sensitive
        # to storage latency and lets readers observe a partially applied schema.
        db.execute('BEGIN IMMEDIATE')
        if state_id is not None and db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("Atomic fresh initialization requires an empty database.")
        db.set_authorizer(_schema_authorizer)
        try:
            for statement in schema_statements():
                db.execute(statement)
        finally:
            # Disabling with None requires Python 3.11+. Allow our fixed
            # update and transaction completion on Python 3.10 as well.
            db.set_authorizer(lambda *_details: sqlite3.SQLITE_OK)
        if state_id is None:
            # Only legacy initialization retains its historical cancellation.
            # A fresh transaction must never cancel work committed after it.
            db.execute("UPDATE jobs SET state='cancelled',finished=? WHERE state IN ('pending','queued') "
                       "AND argv='[]' AND id NOT IN (SELECT id FROM capability_jobs)", (time.time(),))
        else:
            db.execute("UPDATE resource_identity SET state_id=? WHERE id=1", (state_id,))


def publish_helpers(root):
    """Legacy helper publication; fresh setup uses no-replace verified copies."""
    for name in HELPERS:
        source = Path(__file__).resolve().with_name(name)
        installed = root / name
        if source == installed:
            continue
        stage = root / (uuid4().hex + ".tmp")
        try:
            shutil.copyfile(source, stage)
            stage.replace(installed)
        finally:
            stage.unlink(missing_ok=True)



def initialize():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if WINDOWS:
        # An elevated SSH session may create a directory owned by Administrators.
        # Also grant the actual user SID access for the normal desktop worker.
        import ntsecuritycon
        import win32api
        import win32security as security
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), ntsecuritycon.TOKEN_QUERY)
        try:
            account = security.GetTokenInformation(token, security.TokenUser)[0]
        finally:
            token.Close()
        acl = security.ACL()
        for sid in (account, security.ConvertStringSidToSid("S-1-5-18"),
                    security.ConvertStringSidToSid("S-1-5-32-544")):
            acl.AddAccessAllowedAceEx(security.ACL_REVISION,
                                      ntsecuritycon.OBJECT_INHERIT_ACE | ntsecuritycon.CONTAINER_INHERIT_ACE,
                                      ntsecuritycon.FILE_ALL_ACCESS, sid)
        security.SetNamedSecurityInfo(str(ROOT), security.SE_FILE_OBJECT,
                                      security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION,
                                      None, None, acl, None)
    initialize_schema(DATABASE)
    publish_helpers(ROOT)


@contextmanager
def transaction(*, read_only=False):
    if not DATABASE.is_file():
        raise ValueError("Initialize the job runner on this node first.")
    access = "ro" if read_only else "rw"
    with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=" + access, uri=True, timeout=5)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
        expected = _EXPECTED_CORE_STATE.get()
        if expected is not None and resource_policy.state_id(db) != expected:
            raise ValueError("The destination Core state changed. Reverify the node before retrying.")
        yield db


def mode(db):
    return db.execute("SELECT mode FROM policy").fetchone()[0]


def job(db, job_id):
    row = db.execute(f"SELECT {SUMMARY} FROM jobs WHERE id=?", (job_id,)).fetchone()
    if row is None:
        raise ValueError("Unknown job ID on this node.")
    return dict(row)


def tail(job_id, stream):
    path = ROOT / f"{job_id}.{stream}"
    try:
        with path.open("rb") as file:
            size = file.seek(0, os.SEEK_END)
            file.seek(max(0, size - TAIL_BYTES))
            return {"text": file.read(TAIL_BYTES).decode("utf-8", "replace"), "truncated": size > TAIL_BYTES}
    except FileNotFoundError:
        return {"text": "", "truncated": False}


def read_output(db, job_id):
    return dict(job(db, job_id), stdout=tail(job_id, "out"), stderr=tail(job_id, "err"))


def enqueue(db, job_id, program):
    existing = db.execute("SELECT program FROM jobs WHERE id=?", (job_id,)).fetchone()
    if existing:
        if existing[0] != program:
            raise ValueError("Job ID already used for another program.")
        return
    registered = db.execute("SELECT argv FROM programs WHERE name=?", (program,)).fetchone()
    if not registered:
        raise ValueError("Program is not authorized on this node.")
    state = "queued" if mode(db) == "full" else "pending"
    db.execute("INSERT INTO jobs(id,program,argv,state,created) VALUES(?,?,?,?,?)",
               (job_id, program, registered[0], state, time.time()))


def request_stop(db, job_id):
    row = db.execute("SELECT program,state FROM jobs WHERE id=?", (job_id,)).fetchone()
    file_job = row is not None and row[0] == large_files.PROGRAM
    if file_job:
        if not db.in_transaction:
            raise ValueError("File Stop requires the caller's transaction.")
        db.execute("SAVEPOINT file_job_stop")
    try:
        large_files.stop_job(db, job_id)
        if file_job and row[1] in {"pending", "queued", "running"}:
            target = "stopping" if row[1] == "running" else "cancelled"
            db.execute("INSERT INTO file_job_stop_permits VALUES(?,?,?)", (job_id, row[1], target))
        cancelled = db.execute("UPDATE jobs SET state='cancelled',finished=? WHERE id=? AND state IN ('pending','queued')",
                               (time.time(), job_id))
        if cancelled.rowcount:
            # No queued callable will finalize this never-claimed attempt.
            large_files.finish_job(db, job_id, True, "cancelled", None)
        db.execute("UPDATE jobs SET state='stopping' WHERE id=? AND state='running'", (job_id,))
        if file_job and db.execute("SELECT 1 FROM file_job_stop_permits WHERE job_id=?", (job_id,)).fetchone():
            raise ValueError("File Stop compatibility trigger did not consume its permit.")
    except BaseException:
        if file_job:
            db.execute("ROLLBACK TO file_job_stop")
        raise
    finally:
        if file_job:
            db.execute("RELEASE file_job_stop")


def rpc(action, job_id=None, program=None):
    """Fixed dispatcher for the local and SSH interfaces."""
    with transaction() as db:
        if action == "list":
            return {"mode": mode(db),
                    "programs": [r[0] for r in db.execute("SELECT name FROM programs ORDER BY name")],
                    "jobs": [dict(r) for r in db.execute(f"SELECT {SUMMARY} FROM jobs ORDER BY created DESC LIMIT 50")]}
        job_id = str(UUID(job_id))
        if action == "start":
            enqueue(db, job_id, program)
        elif action == "stop":
            request_stop(db, job_id)
        elif action == "read":
            return read_output(db, job_id)
        elif action != "status":
            raise ValueError("Unknown job operation.")
        return job(db, job_id)


def executable_names(path, pathext):
    names = set()
    extensions = {value.strip().casefold() for value in pathext.split(";") if value.strip()}
    for directory in dict.fromkeys(path.split(os.pathsep)):
        if not os.path.isabs(directory):
            continue
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    with suppress(OSError):
                        if not entry.name.isprintable() or not entry.is_file():
                            continue
                        if WINDOWS and os.path.splitext(entry.name)[1].casefold() in extensions:
                            names.add(entry.name.casefold())
                        elif not WINDOWS and os.access(entry.path, os.X_OK):
                            names.add(entry.name)
        except OSError:
            continue
    return names


def discover_tools(prefix="", offset=0, limit=PAGE_LIMIT):
    if not (0 <= offset and 1 <= limit <= PAGE_LIMIT):
        raise ValueError("Invalid inventory page.")
    with transaction() as db:
        saved = db.execute("SELECT path,pathext FROM worker_environment WHERE id=1").fetchone()
        access = mode(db)
    path, pathext = saved or (os.environ.get("PATH", ""), os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD"))
    matching = sorted(name for name in executable_names(path, pathext)
                      if name.casefold().startswith(prefix.casefold()))
    end = offset + limit
    return {"source": "worker" if saved else "request", "mode": access,
            "commands": matching[offset:end], "next_offset": end if end < len(matching) else None}


def active_shell_entry(db, session_id):
    entry = db.execute(
        "SELECT e.job_id, j.state FROM shell_entries e JOIN jobs j ON j.id=e.job_id "
        "WHERE e.session_id=? ORDER BY e.sequence DESC LIMIT 1", (session_id,),
    ).fetchone()
    return entry["job_id"] if entry and entry["state"] in ACTIVE else None


def shell_send(db, session, job_id, program):
    session_id = session["id"]
    if not NAME.fullmatch(program):
        raise ValueError("Enter a single registered program name.")
    linked = db.execute("SELECT session_id FROM shell_entries WHERE job_id=?", (job_id,)).fetchone()
    if linked:
        if linked["session_id"] != session_id:
            raise ValueError("Job ID belongs to another session.")
        # A retried request remains safe even after the session was closed.
        enqueue(db, job_id, program)
    else:
        if session["closed"] is not None:
            raise ValueError("This session is closed.")
        if active_shell_entry(db, session_id):
            raise ValueError("Wait for the session's current command or stop it before sending another.")
        if db.execute("SELECT 1 FROM jobs WHERE id=?", (job_id,)).fetchone():
            raise ValueError("Job ID already used outside this session.")
        enqueue(db, job_id, program)
        db.execute("INSERT INTO shell_entries(session_id,job_id) VALUES(?,?)", (session_id, job_id))
    return job(db, job_id)


def shell_rpc(operation, session_id, job_id=None, program=None, after=0):
    session_id = str(UUID(session_id))
    with transaction() as db:
        if operation == "open":
            db.execute("INSERT OR IGNORE INTO shell_sessions(id,created) VALUES(?,?)", (session_id, time.time()))
        session = db.execute("SELECT id,created,closed FROM shell_sessions WHERE id=?", (session_id,)).fetchone()
        if session is None:
            raise ValueError("Unknown shell session on this node.")
        if operation == "send":
            return shell_send(db, session, str(UUID(job_id)), program)
        if operation == "close" and session["closed"] is None:
            current = active_shell_entry(db, session_id)
            if current:
                request_stop(db, current)
            db.execute("UPDATE shell_sessions SET closed=? WHERE id=?", (time.time(), session_id))
            session = db.execute("SELECT id,created,closed FROM shell_sessions WHERE id=?", (session_id,)).fetchone()
        if operation not in {"open", "read", "close"}:
            raise ValueError("Unknown shell operation.")
        output = None
        if job_id is not None:
            job_id = str(UUID(job_id))
            linked = db.execute(
                "SELECT 1 FROM shell_entries WHERE session_id=? AND job_id=?", (session_id, job_id),
            ).fetchone()
            if not linked:
                raise ValueError("Unknown command in this shell session.")
            output = read_output(db, job_id)
        entries = db.execute(
            "SELECT sequence,job_id FROM shell_entries WHERE session_id=? AND sequence>? "
            "ORDER BY sequence LIMIT ?", (session_id, after, PAGE_LIMIT + 1),
        ).fetchall()
        history = [{"sequence": entry["sequence"], "job": job(db, entry["job_id"])} for entry in entries[:PAGE_LIMIT]]
        next_after = history[-1]["sequence"] if len(entries) > PAGE_LIMIT else None
        return dict(session, mode=mode(db), commands=history, output=output, next_after=next_after)


def dispatch_capability(operation, capability_id=None, job_id=None, revision=None, inputs=None, parameters=None):
    with transaction() as db:
        if operation == "describe":
            return capabilities.describe(db, files, capability_id)
        key = str(UUID(job_id))
        if operation == "queue":
            capabilities.queue(db, files, mode(db), key, capability_id, revision, inputs, parameters)
            return job(db, key)
        if operation == "read":
            exists = db.execute("SELECT 1 FROM capability_jobs c JOIN jobs j ON j.id=c.id "
                                "WHERE c.id=? AND j.program=?", (key, capabilities.valid_id(capability_id))).fetchone()
            return read_output(db, key) if exists else None
        raise ValueError("Unknown capability operation.")


def _dispatch_resources(payload):
    if payload:
        raise ValueError("Resource status is read-only and accepts no parameters.")
    with transaction(read_only=True) as db:
        status = dict(resource_policy.status(db), mode=mode(db),
                      native_execution_enabled=direct_execution.support(db)["enabled"])
    network = worker_resources.network_counters()
    if network is not None:
        status["network_counters"] = network
    try:
        usage = shutil.disk_usage(ROOT)
    except OSError:
        return status
    return {**status, "core_storage": {"total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free}}


def _dispatch_files(payload):
    try:
        with transaction() as db:
            return files.dispatch(db, ROOT, mode(db), **payload)
    except OSError:
        raise ValueError("The file or folder is unavailable, or its filesystem refused the operation.") from None


def file_stage_block(operation, request_id, offset, expected, *, payload=b""):
    with transaction(read_only=operation == "read") as db:
        return files.stage_block(db, ROOT, operation, request_id, offset, expected, payload=payload)


def _dispatch_batch(payload):
    operation, items = payload["operation"], payload["items"]
    if operation not in {"start", "status"} or not 1 <= len(items) <= BATCH_LIMIT:
        raise ValueError("Invalid batch request.")
    results = []
    for item in items:
        try:
            results.append({"job": rpc(operation, item["job_id"], item["program"])})
        except ValueError as error:
            results.append({"error": str(error)})
    return results


def _dispatch_mobile(payload):
    if _EXPECTED_CORE_STATE.get() is not None:
        # Validate this route before calling Mobile's separate job store.
        with transaction(read_only=True):
            pass
    return capabilities.mobile_dispatch(ROOT, **payload)


def dispatch(action, **payload):
    copy_api = {"copy-runtime": copy_runtime_api, "copy-binding": copy_endpoint_runtime,
                "copy-metadata": large_copy_runtime}.get(action)
    if copy_api is not None:
        return copy_api.dispatch(LOCAL_RUNTIME, **payload)
    if action == "large-files":
        if payload.get("operation") in {"block-read", "block-write", "verify-block"}:
            raise ValueError("Use the bounded binary large-file entrypoint.")
        return large_files.dispatch(LOCAL_RUNTIME, **payload)[0]
    if action == "resources":
        return _dispatch_resources(payload)
    if action == "process":
        return dispatch_process(**payload)
    if action == "plan":
        with transaction() as db:
            return plan_journal.dispatch(db, **payload)
    if action == "capability":
        return dispatch_capability(**payload)
    if action == "mobile":
        return _dispatch_mobile(payload)
    if action == "files":
        return _dispatch_files(payload)
    if action == "discover":
        return discover_tools(**payload)
    if action == "shell":
        return shell_rpc(**payload)
    if action != "batch":
        return rpc(action, **payload)

    return _dispatch_batch(payload)


def dispatch_process(operation, protocol_version, job_id=None, **payload):
    if type(protocol_version) is not int or protocol_version not in getattr(direct_execution, "SUPPORTED_PROTOCOLS", (1,)):
        raise ValueError("Unsupported direct process protocol version.")
    read_only = operation in {"info", "read", "terminal-read"}
    with transaction(read_only=read_only) as db:
        if operation == "info" and not payload and job_id is None:
            return dict(direct_execution.support(db, protocol_version=protocol_version), mode=mode(db))
        key = str(UUID(job_id))
        if operation == "execute":
            direct_execution.queue(db, mode(db), key, protocol_version=protocol_version, **payload)
        elif protocol_version == direct_execution.TERMINAL_PROTOCOL_VERSION and operation == "terminal-control":
            if set(payload) != {"event_id", "control", "value"}:
                raise ValueError("A terminal control requires its UUID, operation and value.")
            return direct_execution.queue_terminal_control(db, key, payload["event_id"], payload["control"], payload["value"])
        elif protocol_version == direct_execution.TERMINAL_PROTOCOL_VERSION and operation == "terminal-read":
            if set(payload) != {"offset", "limit"}:
                raise ValueError("Terminal output requires an offset and a page limit.")
            direct_execution.terminal_manifest(db, key)
            details = confirmed_process_details(job(db, key), direct_execution.result(db, key))
            return dict(details, **terminal_output(key, **payload))
        elif operation == "stop" and protocol_version == 2 and set(payload) == {"expected_state_id", "expected_sha256"}:
            expected = payload["expected_state_id"]
            digest = payload["expected_sha256"]
            if (not isinstance(expected, str) or str(UUID(expected)) != expected
                    or not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None
                    or resource_policy.state_id(db) != expected):
                raise ValueError("The targeted process stop belongs to another destination state.")
            manifest = direct_execution.read(db, key)
            if (manifest["protocol_version"] != 2 or manifest.get("destination_state_id") != expected
                    or manifest["sha256"] != digest):
                raise ValueError("The targeted process stop differs from its immutable manifest.")
            request_stop(db, key)
        elif operation == "read" and protocol_version == 2 and set(payload) == {"expected_state_id"}:
            expected = payload["expected_state_id"]
            if (not isinstance(expected, str) or str(UUID(expected)) != expected
                    or resource_policy.state_id(db) != expected):
                raise ValueError("The targeted process read belongs to another destination state.")
            manifest = direct_execution.read(db, key)
            if manifest["protocol_version"] != 2 or manifest.get("destination_state_id") != expected:
                raise ValueError("The targeted process read differs from its immutable destination state.")
        elif operation != "read" or payload:
            raise ValueError("Unknown direct process operation.")
        return confirmed_process_details(read_output(db, key), direct_execution.result(db, key))


def confirmed_process_details(details, value):
    # Legacy workers may report a failed helper's exit without a native outcome.
    if value["outcome"] is None and details["state"] in {"completed", "failed", "unconfirmed"}:
        details.update(state="unconfirmed", exit_code=None)
    elif value["outcome"] is not None:
        details["exit_code"] = value["outcome"]["program_exit_code"]
    return dict(details, **value)


def terminal_output(job_id, offset, limit):
    if (type(offset) is not int or not 0 <= offset <= 2**63 - 1
            or type(limit) is not int or not 1 <= limit <= direct_execution.TERMINAL_PAGE_BYTES):
        raise ValueError("Invalid terminal output page.")
    path = ROOT / f"{job_id}.out"
    try:
        with transfer_storage._open(path) as stream:
            if offset > os.fstat(stream.fileno()).st_size:
                raise ValueError("The terminal offset is beyond the available output.")
            stream.seek(offset)
            output = stream.read(limit)
    except FileNotFoundError:
        if offset:
            raise ValueError("The terminal offset is beyond the available output.") from None
        output = b""
    return {"data_base64": base64.b64encode(output).decode("ascii"), "next_offset": offset + len(output)}


def set_mode(db, new_mode):
    if mode(db) == new_mode:
        return
    db.execute("UPDATE policy SET mode=?", (new_mode,))
    if new_mode == "ask":
        db.execute("UPDATE jobs SET state='pending' WHERE state='queued'")
        db.execute("UPDATE direct_process_jobs SET approved_sha256=NULL,approval_mode=NULL "
                   "WHERE id IN (SELECT id FROM jobs WHERE state='pending')")
        db.execute("UPDATE file_requests SET state='pending' WHERE state='approved' AND auto=1")


def decide(db, job_id, allowed, expected_sha256=None):
    job_id = str(UUID(job_id))
    if allowed and db.execute("SELECT 1 FROM direct_process_jobs WHERE id=?", (job_id,)).fetchone():
        direct_execution.approve(db, job_id, expected_sha256)
        return
    if not allowed and db.execute("SELECT 1 FROM jobs WHERE id=? AND program=? AND state='pending'",
                                  (job_id, large_files.PROGRAM)).fetchone():
        request_stop(db, job_id)
        return
    changed = db.execute("UPDATE jobs SET state=?,finished=? WHERE id=? AND state='pending'",
                         ("queued" if allowed else "cancelled", None if allowed else time.time(), str(UUID(job_id))))
    if not changed.rowcount:
        raise ValueError("Job is not awaiting approval.")


def pending_jobs(db):
    return db.execute(
        "SELECT j.id,j.program,COALESCE(d.manifest,p.manifest,j.argv) AS argv FROM jobs j "
        "LEFT JOIN capability_jobs p ON p.id=j.id LEFT JOIN direct_process_jobs d ON d.id=j.id "
        "WHERE j.state='pending' ORDER BY j.created",
    ).fetchall()


def operator(args):
    with transaction() as db:
        if args.command == "mode":
            set_mode(db, args.mode)
        elif args.command == "resource-policy":
            print(json.dumps(resource_policy.set_policy(db, args.document,
                                                       expected_revision=args.expected_revision)))
        elif args.command == "resource-status":
            print(json.dumps(resource_policy.status(db)))
        elif args.command == "large-files-policy":
            print(json.dumps(transfer_state.set_policy(db, args.document, args.expected_revision)))
        elif args.command == "large-files-pending":
            for row in transfer_state.pending(db):
                print(json.dumps(row))
        elif args.command == "large-copy-policy":
            print(json.dumps(large_copy_state.set_policy(db, args.document, args.expected_revision)))
        elif args.command == "copy-runtime-policy":
            print(json.dumps(copy_io_state.set_policy(db, args.document, args.expected_revision)))
        elif args.command == "large-copy-pending":
            for row in large_copy_state.pending(db):
                print(json.dumps(row))
        elif args.command in {"large-copy-approve", "large-copy-deny"}:
            print(json.dumps(large_copy_state.decide(db, args.id, args.command == "large-copy-approve", args.sha256,
                expected_controller_epoch=args.epoch, expected_authority_state_id=args.state_id)))
        elif args.command == "large-copy-emergency-stop":
            copy_io_state.emergency_stop(db, args.id)
            print(json.dumps(large_copy_state.emergency_stop(db, args.id)))
        elif args.command == "copy-binding-policy":
            print(json.dumps(copy_endpoint_bindings.set_policy(db, args.document, args.expected_revision)))
        elif args.command == "copy-binding-pending":
            for row in copy_endpoint_bindings.pending(db):
                print(json.dumps(row))
        elif args.command in {"copy-binding-approve", "copy-binding-deny"}:
            result = copy_endpoint_bindings.decide(db, args.id, args.command == "copy-binding-approve",
                expected_intent_sha256=args.sha256, expected_binding_revision=args.binding_revision)
            for job_id in result.get("stop_job_ids", []):
                request_stop(db, job_id)
            print(json.dumps(result))
        elif args.command == "copy-binding-emergency-stop":
            result = copy_endpoint_bindings.emergency_stop(db, args.id)
            for job_id in result["stop_job_ids"]:
                request_stop(db, job_id)
            print(json.dumps(result))
        elif args.command in {"large-files-approve", "large-files-deny"}:
            print(json.dumps(transfer_state.decide(db, args.id, args.command == "large-files-approve", args.sha256)))
        elif args.command in {"register", "remove"}:
            if not NAME.fullmatch(args.name):
                raise ValueError("Invalid program name.")
            if args.command == "register":
                if not args.argv or not Path(args.argv[0]).is_absolute() or not Path(args.argv[0]).is_file():
                    raise ValueError("Specify the absolute path of an installed executable and its fixed arguments.")
                db.execute("INSERT OR REPLACE INTO programs VALUES(?,?)", (args.name, json.dumps(args.argv)))
            else:
                db.execute("DELETE FROM programs WHERE name=?", (args.name,))
            db.execute("UPDATE jobs SET state='cancelled',finished=? WHERE program=? AND state IN ('pending','queued')",
                       (time.time(), args.name))
        elif args.command == "pending":
            for row in pending_jobs(db):
                print(json.dumps(dict(row)))
        elif args.command in {"approve", "deny"}:
            decide(db, args.id, args.command == "approve", getattr(args, "sha256", None))
        elif args.command == "process-access":
            direct_execution.set_enabled(db, args.access == "enable")
        elif args.command in {"files-grant", "files-revoke"}:
            if not NAME.fullmatch(args.alias):
                raise ValueError("Invalid folder alias.")
            files.grant(db, args.alias, getattr(args, "directory", None), getattr(args, "write", False))
            for job_id in transfer_state.revoke_root(db, args.alias):
                request_stop(db, job_id)
        elif args.command == "files-pending":
            for row in files.permission_items(db):
                print(json.dumps(dict(row)))
        elif args.command in {"files-approve", "files-deny"}:
            files.decide(db, args.id, args.command == "files-approve")
        elif args.command == "capability-revoke":
            capabilities.revoke(db, args.id)

@contextmanager
def process_lock(path):
    with path.open("a+b") as lock:
        lock.seek(0)
        if WINDOWS:
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield lock


def exclusive_worker():
    return process_lock(ROOT / "worker.lock")


def private_existing(path, *, directory=False):
    """Trust only owner-controlled receipts, never a saved PID or a TTL."""
    path = Path(path)
    info = path.lstat()
    if (path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400
            or not (path.is_dir() if directory else path.is_file())
            or not directory and info.st_nlink != 1):
        raise ValueError("Unsafe worker cleanup storage.")
    if WINDOWS:
        import ntsecuritycon
        import win32api
        import win32security as security
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), ntsecuritycon.TOKEN_QUERY)
        try:
            sid = security.ConvertSidToStringSid(security.GetTokenInformation(token, security.TokenUser)[0])
        finally:
            token.Close()
        trusted = {sid, "S-1-5-18", "S-1-5-32-544"}
        descriptor = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT,
            security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION)
        if security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) not in trusted:
            raise ValueError("Worker cleanup storage has an unexpected owner.")
        acl = descriptor.GetSecurityDescriptorDacl()
        if acl is None:
            raise ValueError("Worker cleanup storage is not private.")
        for index in range(acl.GetAceCount()):
            kind, mask, principal = acl.GetAce(index)
            if kind[0] == security.ACCESS_DENIED_ACE_TYPE:
                continue
            if kind[0] != security.ACCESS_ALLOWED_ACE_TYPE or (
                    mask and security.ConvertSidToStringSid(principal) not in trusted):
                raise ValueError("Worker cleanup storage grants another principal access.")
    elif info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Worker cleanup storage is not owner-private.")
    return info


def private_directory(path):
    path = Path(path)
    try:
        # Windows inherits the already private parent DACL. Its mode0700
        # translation can add a logon-SID ACE instead of the actual owner SID.
        path.mkdir() if WINDOWS else path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    private_existing(path, directory=True)
    return path


def _io_claim(claim):
    fields = {"kind", "run_id", "controller_id", "controller_epoch", "authority_state_id",
              "generation", "cleanup_nonce", "context_sha256"}
    if not isinstance(claim, dict) or set(claim) != fields or claim["kind"] != "copy-io":
        raise ValueError("Invalid internal I/O cleanup identity.")
    for name in ("run_id", "controller_id", "authority_state_id", "generation", "cleanup_nonce"):
        value = claim[name]
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError("I/O cleanup identities must be canonical UUIDs.")
    if type(claim["controller_epoch"]) is not int or not 1 <= claim["controller_epoch"] < 2**63:
        raise ValueError("Invalid controller epoch.")
    _io_digest(claim["context_sha256"])
    return dict(claim)


def _io_digest(value):
    if not isinstance(value, str) or re.fullmatch("[0-9a-f]{64}", value) is None:
        raise ValueError("Use the exact I/O context or intent digest.")
    return value


def _io_directory(path):
    directory = private_directory(path)
    if not WINDOWS:
        descriptor = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    return directory


def claim_document(claim, *, intent_sha256=None, proof=None):
    if isinstance(claim, dict) and claim.get("kind") == "copy-io":
        value = _io_claim(claim)
        if proof not in {"never-launched", "guardian-tree-quiescent"}:
            raise ValueError("I/O cleanup needs its exact guardian proof kind.")
        return dict(value, protocol_version=1, kind="copy-io-cleanup",
                    intent_sha256=_io_digest(intent_sha256), proof=proof)
    if intent_sha256 is not None or proof is not None:
        raise ValueError("CPU cleanup cannot use I/O proof fields.")
    if not isinstance(claim, dict) or set(claim) != {"job_id", "generation", "cleanup_nonce"}:
        raise ValueError("Invalid internal cleanup identity.")
    for value in claim.values():
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError("Cleanup identities must be canonical UUIDs.")
    return dict(protocol_version=2, **claim, cleanup_confirmed=True)


def cleanup_path(claim, *, create=False):
    io = isinstance(claim, dict) and claim.get("kind") == "copy-io"
    _io_claim(claim) if io else claim_document(claim)
    parent = ROOT / "copy-io" / "cleanup" if io else ROOT / "cleanup"
    generation = parent / claim["generation"]
    if create:
        private_existing(ROOT, directory=True)
        if io:
            _io_directory(ROOT / "copy-io")
            _io_directory(parent)
            _io_directory(generation)
        else:
            private_directory(parent)
            private_directory(generation)
    else:
        private_existing(parent, directory=True)
        private_existing(generation, directory=True)
    return generation / (claim["run_id" if io else "job_id"] + "-" + claim["cleanup_nonce"] + ".json")


def _io_launch_path(generation, run_id, nonce, *, create=False):
    for value in (generation, run_id, nonce):
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError("Use canonical I/O launch identities.")
    parent = ROOT / "copy-io"
    directory = parent / "launch" / generation
    if create:
        private_existing(ROOT, directory=True)
        for path in (parent, parent / "launch", directory):
            _io_directory(path)
    else:
        for path in (parent, parent / "launch", directory):
            private_existing(path, directory=True)
    return directory / (run_id + "-" + nonce + ".intent.json")


def _read_io_packet(path):
    before = private_existing(path)
    flags = os.O_RDONLY | (os.O_BINARY if WINDOWS else os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("I/O evidence changed while opening.")
        raw = stream.read(LAUNCH_ACK_BYTES + 1)
        end = os.fstat(stream.fileno())
    after = private_existing(path)
    identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if len(raw) > LAUNCH_ACK_BYTES or identity(before) != identity(end) or identity(before) != identity(after):
        raise ValueError("I/O evidence changed or exceeds its bound.")
    return raw


def prepare_io_launch(claim):
    """LOCAL only, outside SQL: publish durable evidence before launch CAS/Popen."""
    from hashlib import sha256
    claim = _io_claim(claim)
    value = {"version": 1, "kind": "copy-io-launch", "claim": claim}
    path = _io_launch_path(claim["generation"], claim["run_id"], claim["cleanup_nonce"], create=True)
    try:
        publish_private_packet(path, value)
    except FileExistsError:
        pass  # Read/compare exact immutable bytes, never repair or overwrite.
    raw = _read_io_packet(path)
    if raw != json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"):
        raise ValueError("The original I/O launch ticket differs.")
    return {"claim": claim, "intent_sha256": sha256(raw).hexdigest()}


def read_io_launch(generation, run_id, nonce, expected_sha256=None):
    from hashlib import sha256
    raw = _read_io_packet(_io_launch_path(generation, run_id, nonce))
    value = json.loads(raw)
    if (not isinstance(value, dict) or set(value) != {"version", "kind", "claim"}
            or type(value["version"]) is not int or value["version"] != 1 or value["kind"] != "copy-io-launch"):
        raise ValueError("Invalid I/O launch ticket.")
    claim = _io_claim(value["claim"])
    if (claim["generation"], claim["run_id"], claim["cleanup_nonce"]) != (generation, run_id, nonce):
        raise ValueError("I/O launch ticket belongs to another owner.")
    if raw != json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"):
        raise ValueError("Use the exact canonical I/O launch ticket.")
    pin = sha256(raw).hexdigest()
    if expected_sha256 is not None and _io_digest(expected_sha256) != pin:
        raise ValueError("I/O launch intent digest changed.")
    return {"claim": claim, "intent_sha256": pin}


def publish_private_packet(path, value, *, maximum=LAUNCH_ACK_BYTES):
    """Atomic no-clobber publication, private before the first byte is written."""
    path = Path(path)
    private_existing(path.parent, directory=True)
    stage = path.with_name(".receipt-" + uuid4().hex)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if type(maximum) is not int or not 1 <= maximum <= 1024 * 1024:
        raise ValueError("Invalid private packet acceptance bound.")
    if len(raw) > maximum:
        raise ValueError("Worker cleanup receipt is too large.")
    try:
        descriptor = (os.open(stage, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                      if not WINDOWS else os.open(stage, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_BINARY, 0o666))
        with os.fdopen(descriptor, "wb") as stream:
            private_existing(stage)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(stage, path)
    finally:
        stage.unlink(missing_ok=True)
    if not WINDOWS:
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def write_cleanup(claim, *, intent_sha256=None, proof=None):
    if claim is not None:
        publish_private_packet(cleanup_path(claim, create=True),
                               claim_document(claim, intent_sha256=intent_sha256, proof=proof))


def read_cleanup(claim, *, intent_sha256=None):
    if isinstance(claim, dict) and claim.get("kind") == "copy-io":
        try:
            raw = _read_io_packet(cleanup_path(claim))
            value = json.loads(raw)
            expected = claim_document(claim, intent_sha256=intent_sha256,
                                      proof=value.get("proof") if isinstance(value, dict) else None)
            if raw != json.dumps(expected, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"):
                raise ValueError("I/O cleanup receipt differs from the exact original owner.")
            return expected
        except FileNotFoundError:
            return None
    if intent_sha256 is not None:
        raise ValueError("CPU cleanup cannot use an I/O intent digest.")
    expected = claim_document(claim)
    try:
        path = cleanup_path(claim)
        before = private_existing(path)
        flags = os.O_RDONLY | (os.O_BINARY if WINDOWS else os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            current = os.fstat(stream.fileno())
            if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
                raise ValueError("Worker cleanup receipt changed while opening.")
            raw = stream.read(LAUNCH_ACK_BYTES + 1)
        canonical = json.dumps(expected, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(raw) > LAUNCH_ACK_BYTES or raw != canonical:
            raise ValueError("Worker cleanup receipt does not match its exact claim.")
        after = private_existing(path)
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
                before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
            raise ValueError("Worker cleanup receipt changed while reading.")
        return expected
    except FileNotFoundError:
        return None


def linux_children():
    children = Path(f"/proc/self/task/{os.getpid()}/children")
    return [int(pid) for pid in children.read_text(encoding="ascii").split()]


def reap_linux_children(program_pid):
    for pid in linux_children():
        if pid != program_pid:
            with suppress(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)


def stop_linux_program(proc):
    # Keep the leader's PID reserved until its group has received the signal.
    with suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    proc.wait()
    # A subreaper adopts orphaned descendants, including programs that call setsid.
    while True:
        for pid in linux_children():
            with suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            time.sleep(0.025)


@contextmanager
def launch_context(payload):
    """Keep legacy argv unchanged; new launches carry native options as JSON data."""
    if not isinstance(payload, dict):
        yield payload, {"stdin": subprocess.DEVNULL}
        return
    if (payload.keys() != {"protocol_version", "request"}
            or type(payload["protocol_version"]) is not int
            or payload["protocol_version"] != LAUNCH_PROTOCOL_VERSION):
        raise ValueError("Unsupported native launcher protocol.")
    # The public request bound has already been checked before queueing. The
    # internal specification additionally inherits the worker environment.
    spec = direct_execution.request(**payload["request"], _check_size=False)
    if not Path(spec["argv"][0]).is_absolute() or spec["cwd"] is None or spec["env"] is None:
        raise ValueError("The native launcher requires a resolved process specification.")
    with TemporaryFile() as source:
        source.write((spec["stdin_text"] or "").encode("utf-8"))
        source.seek(0)
        yield spec["argv"], {"stdin": source, "cwd": spec["cwd"], "env": spec["env"],
                            "executable": spec["argv"][0]}


def resize_linux_terminal(fd, geometry):
    import fcntl
    import termios

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", geometry["rows"], geometry["columns"], 0, 0))


def is_terminal_launch(payload):
    return isinstance(payload, dict) and "terminal" in payload.get("request", {})


def terminal_launch_spec(payload, claim):
    if (set(payload) != {"protocol_version", "request"} or type(payload["protocol_version"]) is not int
            or payload["protocol_version"] != LAUNCH_PROTOCOL_VERSION or claim is None):
        raise ValueError("The native terminal requires its original job claim.")
    spec = direct_execution.request(**payload["request"], protocol_version=direct_execution.TERMINAL_PROTOCOL_VERSION,
                                    _check_size=False)
    if not Path(spec["argv"][0]).is_absolute() or spec["cwd"] is None or spec["env"] is None:
        raise ValueError("The native terminal requires a resolved process specification.")
    return spec


@contextmanager
def linux_launch(payload, claim):
    if not is_terminal_launch(payload):
        with launch_context(payload) as (argv, options):
            yield subprocess.Popen(argv, start_new_session=True, **options), None
        return
    import fcntl
    import pty
    import termios

    spec = terminal_launch_spec(payload, claim)

    def controlling_terminal():
        # This runs only inside the single-threaded Linux guardian.
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    master, slave = pty.openpty()
    try:
        try:
            os.set_blocking(master, False)
            resize_linux_terminal(slave, spec["terminal"])
            proc = subprocess.Popen(spec["argv"], stdin=slave, stdout=slave, stderr=slave, cwd=spec["cwd"],
                                    env=spec["env"], executable=spec["argv"][0], preexec_fn=controlling_terminal)
        finally:
            os.close(slave)
        yield proc, master
    finally:
        os.close(master)


def drain_terminal_output(master):
    for _ in range(8):
        try:
            block = os.read(master, 8192)
        except BlockingIOError:
            return "waiting"
        except OSError as error:
            if error.errno == errno.EIO:  # Linux reports the closed slave this way.
                return "closed"
            raise
        if not block:
            return "closed"
        sys.stdout.buffer.write(block)
        sys.stdout.buffer.flush()
    return "more"


def apply_terminal_control(claim, write_input, resize):
    job_id = claim["job_id"]
    with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        pending = db.execute("SELECT 1 FROM terminal_controls WHERE job_id=? AND state='pending' LIMIT 1",
                             (job_id,)).fetchone()
    if pending is None:
        return
    with transaction() as db:
        control = db.execute("SELECT sequence,operation,payload FROM terminal_controls "
                             "WHERE job_id=? AND state='pending' ORDER BY sequence LIMIT 1", (job_id,)).fetchone()
        if control is None:
            return
        manifest = direct_execution.terminal_manifest(db, job_id)
        if resource_policy.claim_nonce(db, job_id, claim["generation"]) != claim["cleanup_nonce"]:
            raise ValueError("Terminal control requires the original worker claim.")
        if not direct_execution.terminal_authorized(db, job_id, manifest):
            db.execute("UPDATE terminal_controls SET payload=NULL,state='discarded' WHERE job_id=? AND state='pending'",
                       (job_id,))
            return
        sequence, operation, payload = control
        try:
            if operation == "resize":
                resize(direct_execution.terminal_size(json.loads(payload)))
            elif operation == "input":
                written = write_input(payload)
                if written < len(payload):
                    db.execute("UPDATE terminal_controls SET payload=? WHERE sequence=?", (payload[written:], sequence))
                    return
            else:
                raise ValueError("Invalid queued terminal operation.")
        except (BlockingIOError, BrokenPipeError):
            return
        except OSError as error:
            if error.errno == errno.EIO:
                return  # The slave closed before the control could be delivered.
            raise
        db.execute("UPDATE terminal_controls SET payload=NULL,state='applied' WHERE sequence=?", (sequence,))


def supervise_linux(parent_pid, ready_fd, claim=None):
    import ctypes

    interrupted = False

    def interrupt(signum, frame):
        nonlocal interrupted
        interrupted = True

    signal.signal(signal.SIGTERM, interrupt)
    libc = ctypes.CDLL(None, use_errno=True)
    # PR_SET_PDEATHSIG closes the gap left by a worker killed before its finally.
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Could not supervise the Linux worker")
    if os.getppid() != parent_pid:
        raise RuntimeError("The worker exited before supervision was established.")
    # PR_SET_CHILD_SUBREAPER keeps escaped descendants available for cleanup/reaping.
    if libc.prctl(36, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Could not supervise Linux descendants")
    payload = json.load(sys.stdin)
    if interrupted or os.getppid() != parent_pid:
        raise RuntimeError("The worker exited before its program started.")
    with ExitStack() as stack:
        try:
            proc, master = stack.enter_context(linux_launch(payload, claim))
        except Exception as error:
            os.write(ready_fd, encode_launch_status({"error": str(error)}))
            write_cleanup(claim)  # Popen failed; no native program was created.
            raise
        try:
            with suppress(BrokenPipeError):
                os.write(ready_fd, b'{"started":true}\n')
            def write_input(data):
                return os.write(master, data)

            def resize(geometry):
                resize_linux_terminal(master, geometry)

            while not interrupted and not exited(proc):
                reap_linux_children(proc.pid)
                if master is not None and drain_terminal_output(master) != "closed":
                    apply_terminal_control(claim, write_input, resize)
                time.sleep(0.025)
        finally:
            try:
                native_exited = exited(proc)
            finally:
                stop_linux_program(proc)
                try:
                    if master is not None:
                        while drain_terminal_output(master) == "more":
                            pass
                finally:
                    write_cleanup(claim)
    with suppress(BrokenPipeError):
        result = {"exit_code": proc.returncode}
        if isinstance(payload, dict):
            result["native_exited"] = native_exited
        os.write(ready_fd, json.dumps(result).encode() + b"\n")
    os.close(ready_fd)
    return 0


class UnconfirmedLaunchError(RuntimeError):
    """The launcher may have run the program before losing its confirmation."""


def confirm_linux_launch(proc, ready, payload):
    try:
        proc.stdin.write(payload)
        proc.stdin.close()
        line = ready.readline(8192)
        if not line:
            raise UnconfirmedLaunchError("Linux supervisor exited before confirming program launch.")
        result = json.loads(line)
    except (OSError, ValueError) as error:
        raise UnconfirmedLaunchError("Linux supervisor could not confirm program launch.") from error
    if isinstance(result, dict):
        if set(result) == {"started"} and result["started"] is True:
            return
        if set(result) == {"error"} and isinstance(result["error"], str):
            raise RuntimeError(result["error"] or "Linux program could not start.")
    raise UnconfirmedLaunchError("Linux supervisor returned an invalid launch confirmation.")


@contextmanager
def linux_program_process(argv, stdout, stderr, worker_lock, cleanup=None, claim=None):
    cleanup = {} if cleanup is None else cleanup
    payload = json.dumps(argv).encode()
    reader, writer = os.pipe()
    inherited = (writer,) if worker_lock is None else (writer, worker_lock)
    with os.fdopen(reader, "rb") as ready:
        try:
            command = [sys.executable, "-I", "-B", __file__, "_supervise", str(os.getpid()), str(writer)]
            if claim is not None:
                claim_document(claim)
                command += [claim["generation"], claim["job_id"], claim["cleanup_nonce"]]
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE, stdout=stdout, stderr=stderr, cwd=ROOT,
                start_new_session=True, pass_fds=inherited,
            )
        except BaseException:
            cleanup["confirmed"] = True  # The supervisor never received a launch payload.
            raise
        finally:
            os.close(writer)
        launched = False
        try:
            cleanup["confirmed"] = False
            try:
                confirm_linux_launch(proc, ready, payload)
            except RuntimeError as error:
                if not isinstance(error, UnconfirmedLaunchError):
                    cleanup["confirmed"] = True  # The owned guardian reported Popen failure.
                raise
            launched = True
            yield proc
        finally:
            with suppress(BrokenPipeError):
                proc.stdin.close()
            if not exited(proc):
                proc.terminate()
            # The supervisor retains the worker lock until its process group is stopped.
            proc.wait()
            if claim is not None:
                cleanup["confirmed"] = read_cleanup(claim) is not None
            if launched:
                line = ready.readline(8192)
                result = json.loads(line) if line else {}
                expected = {"exit_code", "native_exited"} if isinstance(argv, dict) else {"exit_code"}
                if (proc.returncode != 0 or set(result) != expected
                        or ("native_exited" in result and type(result["native_exited"]) is not bool)
                        or type(result["exit_code"]) is not int):
                    raise RuntimeError("Linux supervisor could not confirm the program exit.")
                proc.returncode = result["exit_code"]
                proc.native_exited = result.get("native_exited", False)
                cleanup["confirmed"] = True


def _drain_unknown_io_children():
    """Drain CURRENT kernel-owned children; no saved PID is reopened/adopted.

    This guardian is single-threaded and has no SIGCHLD reaper: direct child
    PIDs remain reserved until our waitpid. The subreaper adopts escaped heirs.
    """
    while True:
        for child in linux_children():
            with suppress(ProcessLookupError):
                os.kill(child, signal.SIGKILL)
        try:
            child, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if child == 0:
            time.sleep(0.025)


def _publish_io_cleanup(claim, pin, proof):
    try:
        write_cleanup(claim, intent_sha256=pin, proof=proof)
    except FileExistsError:
        receipt = read_cleanup(claim, intent_sha256=pin)
        if receipt is None or receipt["proof"] != proof:
            raise ValueError("I/O cleanup receipt conflicts with its original owner.")
        descriptor = os.open(cleanup_path(claim).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _finish_io_unstarted_launch(claim, pin):
    while True:
        try:
            _publish_io_cleanup(claim, pin, "never-launched")
            return
        except BaseException:
            pass
        try:
            time.sleep(0.1)
        except BaseException:
            pass


def _finish_unknown_io_launch(claim, pin):
    # Retain the guardian and both inherited flocks if kernel cleanup or
    # durable publication cannot be proved. SIGTERM/interrupt is not release.
    while True:
        try:
            _drain_unknown_io_children()
            _publish_io_cleanup(claim, pin, "guardian-tree-quiescent")
            return
        except BaseException:
            pass
        try:
            time.sleep(0.1)
        except BaseException:
            pass


def supervise_io_linux(parent_pid, ready_fd, generation, run_id, nonce):
    """Internal Linux guardian; identity is durable before reading consent/EOF."""
    import ctypes
    ticket = read_io_launch(generation, run_id, nonce)
    claim, pin = ticket["claim"], ticket["intent_sha256"]
    interrupted, proc, launch_attempted = False, None, False

    def interrupt(signum, frame):
        nonlocal interrupted
        interrupted = True

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)  # Keep owned child PIDs reserved until our reap.
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or libc.prctl(36, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "Could not supervise I/O descendants")
        if interrupted or os.getppid() != parent_pid:
            return 0
        consent = sys.stdin.buffer.readline(65)
        if not consent:
            return 0
        if consent != b'{"launch":true}\n' or sys.stdin.buffer.read(1):
            raise ValueError("Invalid private I/O launch consent.")
        if interrupted or os.getppid() != parent_pid:
            return 0
        command = [sys.executable, "-I", "-B", __file__, "_copy_run", claim["run_id"],
                   claim["authority_state_id"], claim["context_sha256"]]
        launch_attempted = True
        try:
            proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, cwd=ROOT,
                                    start_new_session=True, close_fds=True)
        except BaseException as error:
            with suppress(BrokenPipeError):
                os.write(ready_fd, encode_launch_status({"error": type(error).__name__}))
            raise
        with suppress(BrokenPipeError):
            os.write(ready_fd, b'{"started":true}\n')
        while not interrupted and not exited(proc):
            reap_linux_children(proc.pid)
            time.sleep(0.025)
    finally:
        try:
            if proc is None:
                if launch_attempted:
                    _finish_unknown_io_launch(claim, pin)
                else:
                    _finish_io_unstarted_launch(claim, pin)
            else:
                try:
                    stop_linux_program(proc)
                    write_cleanup(claim, intent_sha256=pin, proof="guardian-tree-quiescent")
                except BaseException:
                    # The leader may already have been reaped. Never retry its
                    # saved PID/group: drain only current kernel-owned children.
                    _finish_unknown_io_launch(claim, pin)
                    raise
                with suppress(BrokenPipeError):
                    os.write(ready_fd, json.dumps({"exit_code": proc.returncode}).encode() + b"\n")
        finally:
            os.close(ready_fd)
    return 0


class IOProcessUnconfirmed(RuntimeError):
    """Retain original guardian/channels/claim; never infer cleanup from a PID."""
    def __init__(self, owner):
        super().__init__("Original I/O guardian cleanup or outcome is unconfirmed.")
        self.owner = owner


def _finish_io_owner(owner):
    if owner.get("finalized"):
        return
    proc = owner["process"]
    if not owner.get("guardian_waited"):
        with suppress(BrokenPipeError):
            proc.stdin.close()
        if not exited(proc):
            proc.terminate()
        proc.wait()
        owner["guardian_exit_code"] = proc.returncode
        owner["guardian_waited"] = True
    receipt = owner["receipt"] or read_cleanup(owner["claim"], intent_sha256=owner["intent_sha256"])
    if receipt is None:
        raise IOProcessUnconfirmed(owner)
    owner["receipt"] = receipt
    if owner["started"]:
        if "outcome" not in owner:
            line = owner["ready"].readline(LAUNCH_ACK_BYTES + 1)
            owner["outcome"] = json.loads(line) if line else None
        result = owner["outcome"]
        if (owner["guardian_exit_code"] != 0 or not isinstance(result, dict) or set(result) != {"exit_code"}
                or type(result["exit_code"]) is not int or receipt["proof"] != "guardian-tree-quiescent"):
            raise IOProcessUnconfirmed(owner)
        proc.returncode = result["exit_code"]
    owner["ready"].close()
    owner["finalized"] = True


@contextmanager
def io_program_process(claim, stdout, stderr, worker_lock, controller_lock, *, intent_sha256):
    """LOCAL launcher only; caller already owns SQL ticket/CAS and both flocks.

    No CPU job or claim is created. Unknown cleanup retains original objects;
    caller must retain/reconcile IOProcessUnconfirmed.owner before any release.
    """
    if WINDOWS or not sys.platform.startswith("linux"):
        raise ValueError("The I/O guardian is qualified only for Linux.")
    claim = _io_claim(claim)
    _io_digest(intent_sha256)
    ticket = read_io_launch(claim["generation"], claim["run_id"], claim["cleanup_nonce"], intent_sha256)
    if ticket["claim"] != claim:
        raise ValueError("The exact prepared I/O launch claim differs.")
    lock_identities = []
    for descriptor in (worker_lock, controller_lock):
        if type(descriptor) is not int or descriptor < 0:
            raise ValueError("Pass original owned lock descriptors.")
        info = os.fstat(descriptor)
        lock_identities.append((info.st_dev, info.st_ino))
    if lock_identities[0] == lock_identities[1]:
        raise ValueError("Worker and controller need distinct original lock files.")
    owner = {"claim": claim, "intent_sha256": ticket["intent_sha256"], "process": None,
             "ready": None, "started": False, "receipt": None, "stdout": stdout, "stderr": stderr,
             "lock_fds": (worker_lock, controller_lock), "writer": None}
    reader, writer = os.pipe()
    try:
        owner["ready"] = os.fdopen(reader, "rb", buffering=0)
        owner["writer"] = os.fdopen(writer, "wb", buffering=0)
    except BaseException:
        if owner["ready"] is None:
            os.close(reader)
        else:
            owner["ready"].close()
        os.close(writer)
        raise
    try:
        command = [sys.executable, "-I", "-B", str(ROOT / "jobs.py"), "_supervise_io", str(os.getpid()), str(writer),
                   claim["generation"], claim["run_id"], claim["cleanup_nonce"]]
        owner["process"] = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
            cwd=ROOT, start_new_session=True, pass_fds=tuple(dict.fromkeys((writer, worker_lock, controller_lock))))
        owner["writer"].close()
        confirm_linux_launch(owner["process"], owner["ready"], b'{"launch":true}\n')
        owner["started"] = True
        owner["process"].io_owner = owner
        yield owner["process"]
    except BaseException as error:
        owner["error"] = error
        raise
    finally:
        try:
            owner["writer"].close()
            if owner["process"] is None:
                owner["ready"].close()
            else:
                _finish_io_owner(owner)
        except IOProcessUnconfirmed:
            raise
        except BaseException as error:
            owner["cleanup_error"] = error
            raise IOProcessUnconfirmed(owner) from None
        if "error" in owner:
            owner["error"].io_owner = owner


def encode_launch_status(value):
    packet = json.dumps(value).encode("utf-8") + b"\n"
    if len(packet) <= LAUNCH_ACK_BYTES:
        return packet
    if set(value) != {"error"} or not isinstance(value["error"], str):
        raise ValueError("Native launch acknowledgment exceeds its byte budget.")
    message = value["error"]
    while True:
        message = message[:len(message) // 2]
        clipped = {"error": message + " [diagnostic truncated; see stderr]"}
        packet = json.dumps(clipped).encode("utf-8") + b"\n"
        if len(packet) <= LAUNCH_ACK_BYTES:
            return packet


def write_launch_status(value, *, completed=False):
    # The launcher cwd is a fresh private directory created by its parent.
    # No acknowledgment filename or directory comes from the JSON request.
    target = Path("outcome.json" if completed else "ready.json")
    stage = Path("outcome.tmp" if completed else "ready.tmp")
    packet = encode_launch_status(value)
    with stage.open("xb") as stream:
        stream.write(packet)
    stage.replace(target)


def windows_launch(payload):
    # The enclosing JobObject owns cleanup even if an acknowledgment is lost.
    with launch_context(payload) as (argv, options):
        if isinstance(payload, list):
            options["cwd"] = ROOT  # The private acknowledgment cwd belongs only to the helper.
        try:
            proc = subprocess.Popen(argv, **options)
        except Exception as error:
            write_launch_status({"error": str(error)})
            raise
        write_launch_status({"started": True})
        code = proc.wait()
        # Never replace the ready file while another Windows process has it
        # open without FILE_SHARE_DELETE. Each acknowledgment is immutable.
        write_launch_status({"started": True, "exit_code": code}, completed=True)
    return 0


def start_conpty_program(kernel, pseudoconsole, spec):
    import ctypes
    from ctypes import wintypes

    class StartupInfo(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD), ("reserved", wintypes.LPWSTR),
            ("desktop", wintypes.LPWSTR), ("title", wintypes.LPWSTR),
            ("x", wintypes.DWORD), ("y", wintypes.DWORD),
            ("width", wintypes.DWORD), ("height", wintypes.DWORD),
            ("columns", wintypes.DWORD), ("rows", wintypes.DWORD),
            ("fill", wintypes.DWORD), ("flags", wintypes.DWORD),
            ("show", wintypes.WORD), ("reserved_size", wintypes.WORD),
            ("reserved_bytes", ctypes.c_void_p), ("stdin", wintypes.HANDLE),
            ("stdout", wintypes.HANDLE), ("stderr", wintypes.HANDLE),
        ]

    class StartupInfoEx(ctypes.Structure):
        _fields_ = [("startup", StartupInfo), ("attributes", ctypes.c_void_p)]

    class ProcessInfo(ctypes.Structure):
        _fields_ = [("process", wintypes.HANDLE), ("thread", wintypes.HANDLE),
                    ("pid", wintypes.DWORD), ("tid", wintypes.DWORD)]

    kernel.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    kernel.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    kernel.UpdateProcThreadAttribute.restype = wintypes.BOOL
    kernel.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel.DeleteProcThreadAttributeList.restype = None
    kernel.CreateProcessW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL,
        wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(StartupInfoEx),
        ctypes.POINTER(ProcessInfo),
    ]
    kernel.CreateProcessW.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    size = ctypes.c_size_t()
    kernel.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    if not size.value:
        raise ctypes.WinError(ctypes.get_last_error())
    attributes = ctypes.create_string_buffer(size.value)
    if not kernel.InitializeProcThreadAttributeList(attributes, 1, 0, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        pseudoconsole_attribute = 0x00020016
        if not kernel.UpdateProcThreadAttribute(attributes, 0, pseudoconsole_attribute, pseudoconsole,
                                                ctypes.sizeof(pseudoconsole), None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        startup, process = StartupInfoEx(), ProcessInfo()
        startup.startup.cb = ctypes.sizeof(startup)
        # Explicit NULL standard handles let ConPTY attach all three streams.
        # Otherwise Windows can duplicate the launcher's redirected streams.
        startup.startup.flags = subprocess.STARTF_USESTDHANDLES
        startup.attributes = ctypes.addressof(attributes)
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(spec["argv"]))
        # Windows expects a sorted, double-NUL-terminated Unicode environment block.
        entries = (f"{key}={spec['env'][key]}" for key in sorted(spec["env"], key=str.casefold))
        environment = ctypes.create_unicode_buffer("\0".join(entries) + "\0")
        flags = 0x00080000 | 0x00000400  # EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
        if not kernel.CreateProcessW(spec["argv"][0], command, None, None, False, flags, environment, spec["cwd"],
                                     ctypes.byref(startup), ctypes.byref(process)):
            raise ctypes.WinError(ctypes.get_last_error())
        kernel.CloseHandle(process.thread)
        return process.process
    finally:
        kernel.DeleteProcThreadAttributeList(attributes)


def windows_terminal_launch(payload, claim):
    import ctypes
    from ctypes import wintypes
    import msvcrt
    import win32event
    import win32process

    class Coord(ctypes.Structure):
        _fields_ = [("columns", wintypes.SHORT), ("rows", wintypes.SHORT)]

    def dimensions(geometry):
        return Coord(geometry["columns"], geometry["rows"])

    def check_hresult(code, operation):
        if code < 0:
            raise OSError(f"{operation} failed (HRESULT 0x{code & 0xFFFFFFFF:08x}).")

    def drain_output(source):
        with source:
            while block := source.read(8192):
                sys.stdout.buffer.write(block)
                sys.stdout.buffer.flush()

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreatePseudoConsole.argtypes = [
        Coord, wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    kernel.CreatePseudoConsole.restype = wintypes.LONG
    kernel.ResizePseudoConsole.argtypes = [wintypes.HANDLE, Coord]
    kernel.ResizePseudoConsole.restype = wintypes.LONG
    kernel.ClosePseudoConsole.argtypes = [wintypes.HANDLE]
    kernel.ClosePseudoConsole.restype = None
    kernel.SetNamedPipeHandleState.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p,
    ]
    kernel.SetNamedPipeHandleState.restype = wintypes.BOOL
    kernel.WriteFile.argtypes = [
        wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    kernel.WriteFile.restype = wintypes.BOOL
    pseudoconsole = wintypes.HANDLE()

    def open_pipe(reader, writer):
        read_fd, write_fd = os.pipe()
        return (reader.enter_context(os.fdopen(read_fd, "rb", buffering=0)),
                writer.enter_context(os.fdopen(write_fd, "wb", buffering=0)))

    def resize(geometry):
        check_hresult(kernel.ResizePseudoConsole(pseudoconsole, dimensions(geometry)), "ResizePseudoConsole")

    with ExitStack() as stack:
        try:
            spec = terminal_launch_spec(payload, claim)
            # Release the console-side duplicates before waiting for output EOF.
            with ExitStack() as console_ends:
                host_read, console_write = open_pipe(stack, console_ends)
                console_read, host_write = open_pipe(console_ends, stack)
                input_handle = msvcrt.get_osfhandle(host_write.fileno())
                # Only the host writer is nonblocking. The ConPTY ends remain synchronous.
                pipe_nowait = wintypes.DWORD(1)
                if not kernel.SetNamedPipeHandleState(input_handle, ctypes.byref(pipe_nowait), None, None):
                    raise ctypes.WinError(ctypes.get_last_error())
                # Drain on a separate thread during creation and shutdown too.
                output = Thread(target=drain_output, args=(host_read,), daemon=True)
                output.start()
                stack.callback(output.join)
                check_hresult(kernel.CreatePseudoConsole(
                    dimensions(spec["terminal"]), msvcrt.get_osfhandle(console_read.fileno()),
                    msvcrt.get_osfhandle(console_write.fileno()), 0, ctypes.byref(pseudoconsole)), "CreatePseudoConsole")
                stack.callback(kernel.ClosePseudoConsole, pseudoconsole)
                process = start_conpty_program(kernel, pseudoconsole, spec)
                stack.callback(kernel.CloseHandle, process)
        except Exception as error:
            write_launch_status({"error": str(error)})
            raise

        def write_input(data):
            written = wintypes.DWORD()
            if not kernel.WriteFile(input_handle, data, len(data), ctypes.byref(written), None):
                code = ctypes.get_last_error()
                if code in {109, 232, 233}:  # The pipe stopped accepting input.
                    raise BrokenPipeError()
                raise ctypes.WinError(code)
            return written.value

        write_launch_status({"started": True})
        while win32event.WaitForSingleObject(process, 25) == win32event.WAIT_TIMEOUT:
            try:
                apply_terminal_control(claim, write_input, resize)
            except OSError:
                # The console can disappear between checking the process and applying a control.
                if win32event.WaitForSingleObject(process, 0) != win32event.WAIT_OBJECT_0:
                    raise
                break
        code = win32process.GetExitCodeProcess(process)
        write_launch_status({"started": True, "exit_code": code}, completed=True)
    return 0


def _read_windows_launch_status(path):
    """Preserve native sharing errors and own the original handle exactly once."""
    import ctypes
    from ctypes import wintypes
    import msvcrt
    import stat

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.CreateFileW(str(path), 0x80000000, 0x00000007, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Native launch acknowledgment is not a regular non-reparse file.")
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            descriptor = None  # The stream owns the CRT descriptor and original handle.
            return stream.read(LAUNCH_ACK_BYTES + 1)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def read_launch_status(path):
    try:
        if os.name == "nt":
            raw = _read_windows_launch_status(path)
        else:
            with path.open("rb") as stream:
                raw = stream.read(8193)
        if len(raw) > 8192:
            raise ValueError("Oversized native launch acknowledgment.")
        value = json.loads(raw)
    except FileNotFoundError:
        return None
    if not isinstance(value, dict):
        raise UnconfirmedLaunchError("Invalid native launch acknowledgment.")
    return value


def confirm_windows_launch(proc, status):
    deadline = time.monotonic() + 10
    while True:
        try:
            value = read_launch_status(status)
        except (ValueError, OSError) as error:
            # A scanner may briefly hold our immutable acknowledgment. Retry
            # only its read, never launch the program again or accept bad JSON.
            if (WINDOWS and isinstance(error, OSError) and getattr(error, "winerror", None) in {32, 33}
                    and time.monotonic() < deadline):
                time.sleep(0.025)
                continue
            codes = ", ".join(f"{name}={getattr(error, name)}" for name in ("winerror", "errno")
                              if type(getattr(error, name, None)) is int)
            detail = type(error).__name__ + (", " + codes if codes else "")
            raise UnconfirmedLaunchError(f"Windows could not confirm program launch ({detail}).") from error
        if value is not None:
            if set(value) == {"error"} and isinstance(value["error"], str):
                raise RuntimeError(value["error"])
            if (value.get("started") is True and value.keys() <= {"started", "exit_code"}
                    and ("exit_code" not in value or type(value["exit_code"]) is int)):
                return
            raise UnconfirmedLaunchError("Windows returned an invalid launch acknowledgment.")
        if proc.poll() is not None or time.monotonic() >= deadline:
            raise UnconfirmedLaunchError("Windows helper exited before confirming program launch.")
        time.sleep(0.025)


def windows_supervise(parent_handle, control_handle, ack_leaf, claim=None):
    """Own the JobObject outside it; retain the real worker handle through cleanup."""
    import msvcrt
    import win32api
    import win32event
    import win32job

    if not re.fullmatch(r"native-launch-[0-9a-f]{32}", ack_leaf):
        raise ValueError("Invalid private guardian acknowledgment directory.")
    ack = ROOT / ack_leaf
    private_existing(ack, directory=True)
    stopped = Event()
    control_fd = msvcrt.open_osfhandle(control_handle, os.O_RDONLY | os.O_BINARY)

    def control():
        try:
            os.read(control_fd, 1)
        except OSError:
            pass
        finally:
            os.close(control_fd)
            stopped.set()

    Thread(target=control, daemon=True).start()
    group, proc, cleanup_confirmed = None, None, False
    outcome = {"cleanup_confirmed": False, "native_exited": False, "exit_code": None}
    try:
        payload = json.load(sys.stdin)
        if stopped.is_set() or win32event.WaitForSingleObject(parent_handle, 0) == win32event.WAIT_OBJECT_0:
            raise RuntimeError("The original worker exited before its program started.")
        group = win32job.CreateJobObject(None, "Vincula-" + uuid4().hex)
        limits = win32job.QueryInformationJobObject(group, win32job.JobObjectExtendedLimitInformation)
        limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(group, win32job.JobObjectExtendedLimitInformation, limits)
        # This helper waits for JSON until containment is established. Neither
        # the guardian nor its original-worker handle belongs to the JobObject.
        terminal = is_terminal_launch(payload)
        command = [sys.executable, "-I", "-B", __file__]
        if terminal:
            claim_document(claim)
            command += ["_terminal_launch", claim["generation"], claim["job_id"], claim["cleanup_nonce"]]
        else:
            command.append("_launch")
        proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                                creationflags=subprocess.CREATE_NO_WINDOW, cwd=ack, close_fds=True)
        try:
            win32job.AssignProcessToJobObject(group, int(proc._handle))
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        proc.stdin.write(json.dumps(payload).encode())
        proc.stdin.close()
        drain_deadline = None
        while proc.poll() is None and not stopped.is_set():
            if win32event.WaitForSingleObject(parent_handle, 0) == win32event.WAIT_OBJECT_0:
                break
            if terminal and drain_deadline is None and (ack / "outcome.json").is_file():
                # Older Windows can wait inside ClosePseudoConsole while descendants keep it open.
                drain_deadline = time.monotonic() + 3
            if drain_deadline is not None and time.monotonic() >= drain_deadline:
                break
            time.sleep(0.025)
    finally:
        try:
            if proc is not None:
                with suppress(OSError):
                    proc.stdin.close()
            if group is not None:
                win32job.TerminateJobObject(group, 1)
                if proc is not None:
                    proc.wait(timeout=5)
                deadline = time.monotonic() + 5
                while win32job.QueryInformationJobObject(group, win32job.JobObjectBasicAccountingInformation)["ActiveProcesses"]:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Windows could not confirm descendant cleanup.")
                    time.sleep(0.025)
            cleanup_confirmed = True  # No program, or the original JobObject is empty.
            native = read_launch_status(ack / "outcome.json")
            if (native is not None and set(native) == {"started", "exit_code"}
                    and native["started"] is True and type(native["exit_code"]) is int):
                outcome.update(native_exited=True, exit_code=native["exit_code"])
            outcome["cleanup_confirmed"] = True
            write_cleanup(claim)
            publish_private_packet(ack / "guardian-outcome.json", outcome)
        finally:
            if group is not None:
                group.Close()
            win32api.CloseHandle(parent_handle)
    return 0 if cleanup_confirmed else 1


@contextmanager
def windows_program_process(argv, stdout, stderr, cleanup, claim):
    import msvcrt
    import win32api
    import win32con

    ack = reader = writer = parent = proc = None
    launched = False
    try:
        ack = private_directory(ROOT / ("native-launch-" + uuid4().hex))
        reader, writer = os.pipe()
        inherited = msvcrt.get_osfhandle(reader)
        current = win32api.GetCurrentProcess()
        # This is an inherited handle to the original object, never OpenProcess(saved_pid).
        parent = win32api.DuplicateHandle(current, current, current, win32con.SYNCHRONIZE, True, 0)
        os.set_handle_inheritable(inherited, True)
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {"handle_list": [inherited, int(parent)]}
        command = [sys.executable, "-I", "-B", __file__, "_windows_supervise", str(int(parent)), str(inherited), ack.name]
        if claim is not None:
            claim_document(claim)
            command += [claim["generation"], claim["job_id"], claim["cleanup_nonce"]]
        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr, cwd=ROOT,
                close_fds=True, startupinfo=startup, creationflags=subprocess.CREATE_NO_WINDOW)
        finally:
            parent.Close()
            parent = None
            os.close(reader)
            reader = None
        try:
            cleanup["confirmed"] = False
            proc.stdin.write(json.dumps(argv).encode())
            proc.stdin.close()
            confirm_windows_launch(proc, ack / "ready.json")
            launched = True
            yield proc
        finally:
            normal_exit = proc.poll() is not None
            with suppress(OSError):
                proc.stdin.close()
            os.close(writer)
            writer = None
            # Do not kill a guardian whose JobObject cleanup is still uncertain.
            proc.wait(timeout=15)
            outcome = read_launch_status(ack / "guardian-outcome.json")
            if (outcome is None or set(outcome) != {"cleanup_confirmed", "native_exited", "exit_code"}
                    or outcome["cleanup_confirmed"] is not True or type(outcome["native_exited"]) is not bool
                    or outcome["exit_code"] is not None and type(outcome["exit_code"]) is not int):
                raise UnconfirmedLaunchError("Windows guardian did not confirm cleanup.")
            cleanup["confirmed"] = True
            proc.returncode = outcome["exit_code"]
            proc.native_exited = outcome["native_exited"]
            if launched and normal_exit and not proc.native_exited:
                raise UnconfirmedLaunchError("Windows could not confirm the native program exit.")
    finally:
        if proc is None:
            cleanup["confirmed"] = True  # No guardian received a launch specification.
        if writer is not None:
            os.close(writer)
        if reader is not None:
            os.close(reader)
        if parent is not None:
            parent.Close()
        if ack is not None and cleanup.get("confirmed"):
            shutil.rmtree(ack, ignore_errors=True)


@contextmanager
def program_process(argv, stdout, stderr, worker_lock=None, *, cleanup=None, claim=None):
    cleanup = {} if cleanup is None else cleanup
    cleanup["confirmed"] = True  # No launch until the owned guardian receives its private payload.
    if WINDOWS:
        with windows_program_process(argv, stdout, stderr, cleanup, claim) as proc:
            yield proc
    else:
        with linux_program_process(argv, stdout, stderr, worker_lock, cleanup, claim) as proc:
            yield proc


def exited(proc):
    if WINDOWS:
        return proc.poll() is not None
    # Observe the exit without reaping until cleanup has signaled the process group.
    return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def run_one(row, worker_lock=None, generation=None):
    job_id = row["id"]
    code = None
    state = "unconfirmed"
    proc = None
    direct = "program" in row.keys() and row["program"] in direct_execution.PROGRAMS.values()
    reason = "unconfirmed"
    cleanup = {"confirmed": True}
    claim = None
    finalize = False
    try:
        with ExitStack() as stack:
            with transaction() as db:
                current = job(db, job_id)["state"]
                if current not in {"running", "stopping"}:
                    return  # A delayed callable cannot revive a terminal job.
                finalize = True
                stopped_before_launch = current == "stopping"
                if not stopped_before_launch:
                    direct = direct or db.execute("SELECT 1 FROM direct_process_jobs WHERE id=?", (job_id,)).fetchone() is not None
                    if direct:
                        spec = direct_execution.launch_spec(db, job_id, os.environ)
                        argv = {"protocol_version": LAUNCH_PROTOCOL_VERSION, "request": spec}
                    elif row["program"] == large_files.PROGRAM:
                        argv = large_files.arguments(LOCAL_RUNTIME, db, job_id)
                    else:
                        argv = (capabilities.arguments(db, job_id, ROOT) if capabilities.ID.fullmatch(row["program"])
                                else json.loads(row["argv"]))
            if stopped_before_launch:
                state = "cancelled"
                reason = "stop"
                return
            # File creation, Popen, launch acknowledgments and cleanup must never
            # hold BEGIN IMMEDIATE: another job's stop/status remains available.
            out = stack.enter_context((ROOT / f"{job_id}.out").open("xb"))
            err = stack.enter_context((ROOT / f"{job_id}.err").open("xb"))
            with transaction() as db:
                current = job(db, job_id)["state"]
                if current not in {"running", "stopping"}:
                    finalize = False
                    return
                if current == "stopping":
                    state, reason = "cancelled", "stop"
                    return
                # Revalidate destination authorization after preparation I/O.
                if direct:
                    spec = direct_execution.launch_spec(db, job_id, os.environ)
                    argv = {"protocol_version": LAUNCH_PROTOCOL_VERSION, "request": spec}
                elif capabilities.ID.fullmatch(row["program"]):
                    argv = capabilities.arguments(db, job_id, ROOT)
                elif row["program"] == large_files.PROGRAM:
                    argv = large_files.arguments(LOCAL_RUNTIME, db, job_id)
                if generation is not None:
                    nonce = resource_policy.claim_nonce(db, job_id, generation)
                    claim = {"job_id": job_id, "generation": generation, "cleanup_nonce": nonce}
                    changed = db.execute("UPDATE worker_launches SET launch_possible=1 WHERE id=? AND generation=? AND cleanup_nonce=? AND launch_possible=0",
                                         (job_id, generation, nonce))
                    if changed.rowcount != 1:
                        finalize = False
                        return  # This invocation does not own the launch ticket.
            cleanup["confirmed"] = False
            proc = stack.enter_context(program_process(argv, out, err, worker_lock, cleanup=cleanup, claim=claim))
            deadline = time.monotonic() + spec["timeout_seconds"] if direct else None
            timed_out = False
            while not exited(proc):
                with transaction() as db:
                    stopping = job(db, job_id)["state"] == "stopping"
                if stopping:
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    break
                time.sleep(0.2)
            else:
                stopping = False
        if direct and timed_out and getattr(proc, "native_exited", False):
            # A late coordinator read must not turn an already confirmed native
            # exit into a timeout simply because it noticed the helper later.
            timed_out = False
        state = "cancelled" if stopping else "failed" if timed_out else "completed"
        reason = "stop" if stopping else "timeout" if timed_out else "exit"
        code = proc.returncode
    except Exception as error:
        if proc is None and not isinstance(error, UnconfirmedLaunchError):
            state = "failed"
        reason = "launch_error" if state == "failed" else "unconfirmed"
        with suppress(OSError), (ROOT / f"{job_id}.err").open("ab") as err:
            err.write(str(error).encode("utf-8", "replace"))
    finally:
        if finalize:
            with transaction() as db:
                db.execute("UPDATE jobs SET state=?,exit_code=?,finished=? WHERE id=?", (state, code, time.time(), job_id))
                if direct:
                    started = None if state == "unconfirmed" and proc is None else proc is not None
                    direct_execution.record_outcome(db, job_id, state, code, reason, started)
                if generation is not None:
                    resource_policy.finish(db, job_id, generation, cleanup_confirmed=cleanup["confirmed"])
                large_files.finish_job(db, job_id, cleanup["confirmed"], state, code)


def submit_claimed(pool, rows, active, worker_lock, generation):
    for index, row in enumerate(rows):
        try:
            active[row["id"]] = pool.submit(run_one, row, worker_lock, generation)
        except BaseException:
            # submit can enqueue a WorkItem before Thread.start raises. Its future
            # was never returned, so keep every claim and stop the uncertain item
            # plus this batch's unsubmitted items. Only a drained executor proves
            # that launch_possible=0 cannot subsequently become a native launch.
            with transaction() as db:
                for pending in rows[index:]:
                    if db.execute("SELECT 1 FROM worker_launches WHERE id=? AND generation=?",
                                  (pending["id"], generation)).fetchone():
                        request_stop(db, pending["id"])
            raise


def work():
    with exclusive_worker() as ownership:
        shutdown = ROOT / "worker.stop"
        shutdown.unlink(missing_ok=True)
        generation = str(uuid4())
        with transaction() as db:
            unknown = db.execute("SELECT id FROM jobs WHERE state IN ('running','stopping') "
                "AND id NOT IN (SELECT id FROM resource_claims WHERE released IS NULL)").fetchall()
            if unknown:
                raise RuntimeError("An older worker left active jobs without cleanup ownership; operator reconciliation is required.")
            db.execute("INSERT OR REPLACE INTO worker_environment VALUES(1,?,?)",
                       (os.environ.get("PATH", ""), os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")))
            db.execute("UPDATE jobs SET state='unconfirmed',finished=? WHERE state IN ('running','stopping')",
                       (time.time(),))
            resource_policy.worker_start(db, generation, platform="windows" if WINDOWS else "linux")
            direct_execution.terminal_worker_started(db, generation)
        # Threads persist for the entire owner lifetime. Linux PDEATHSIG follows
        # the spawning thread, so do not retire it before its guardian's cleanup.
        pool = ThreadPoolExecutor(max_workers=resource_policy.MAX_JOBS, thread_name_prefix="vincula-job")
        sampler = ThreadPoolExecutor(max_workers=1, thread_name_prefix="vincula-resources")
        io_pool = None
        try:
            if not WINDOWS:
                io_pool = copy_io_worker.Runtime(LOCAL_RUNTIME, ownership.fileno(), generation,
                                                 copy_controller.helper_digest(LOCAL_RUNTIME))
            active, next_observation, latest_observation, scan = {}, 0.0, None, {}
            pending_observation = None
            while active or not shutdown.exists():
                for job_id, future in list(active.items()):
                    if future.done():
                        with suppress(Exception):
                            future.result()
                        del active[job_id]
                reconcile_cleanup(set(active))
                if pending_observation is not None and pending_observation.done():
                    latest_observation = pending_observation.result()
                    pending_observation = None
                    next_observation = time.monotonic() + 1.0
                if pending_observation is None and not shutdown.exists() and time.monotonic() >= next_observation:
                    # Sampling can block on OS I/O. Only publish completed, timestamped samples.
                    pending_observation = sampler.submit(worker_resources.observe)
                with transaction() as db:
                    resource_policy.heartbeat(db, generation, observation=latest_observation)
                    transfer_state.worker_seen(db, generation)
                    large_copy_state.worker_seen(db, generation,
                                                 expected_authority_state_id=resource_policy.state_id(db))
                    copy_endpoint_bindings.worker_seen(db, generation,
                                                       expected_state_id=resource_policy.state_id(db))
                if io_pool is not None:
                    if shutdown.exists():
                        io_pool.stop()
                    io_pool.pulse()
                if not shutdown.exists() and len(active) < resource_policy.MAX_JOBS:
                    rows, failures = claim_jobs(generation, resource_policy.MAX_JOBS - len(active), scan=scan)
                    for job_id, diagnostic in failures:
                        with (ROOT / f"{job_id}.err").open("ab") as err:
                            err.write(diagnostic.encode("utf-8", "replace"))
                    submit_claimed(pool, rows, active, ownership.fileno(), generation)
                time.sleep(0.1)
        finally:
            try:
                if io_pool is not None:
                    io_pool.shutdown()
            finally:
                # Drain the original CPU executor even if I/O custody remains
                # unknown. Neither executor's failure may skip the other's join.
                pool.shutdown(wait=True)
                sampler.shutdown(wait=True)
                reconcile_cleanup(set())
                if io_pool is None or io_pool.closed:
                    with transaction() as db:
                        resource_policy.worker_stopped(db, generation)


def reconcile_cleanup(active):
    with transaction() as db:
        claims = resource_policy.status(db)["claims"]
        pending = []
        for item in claims:
            job_id, generation = item["job_id"], item["generation"]
            if job_id in active:
                continue
            nonce = resource_policy.claim_nonce(db, job_id, generation)
            row = db.execute("SELECT launch_possible FROM worker_launches WHERE id=? AND generation=? AND cleanup_nonce=?",
                             (job_id, generation, nonce)).fetchone()
            pending.append(({"job_id": job_id, "generation": generation, "cleanup_nonce": nonce},
                            row is not None and row[0] == 0))
    for claim, never_launched in pending:
        try:
            receipt = claim_document(claim) if never_launched else read_cleanup(claim)
            if receipt is not None:
                with transaction() as db:
                    resource_policy.reconcile(db, receipt)
                    large_files.reconcile_job(db, claim["job_id"])
                    db.execute("UPDATE jobs SET state='unconfirmed',exit_code=NULL,finished=? "
                               "WHERE id=? AND state IN ('running','stopping')", (time.time(), claim["job_id"]))
        except (OSError, ValueError):
            # Missing/untrusted evidence reserves capacity; no PID adoption or TTL.
            continue


def claim_jobs(generation, limit, *, scan=None):
    rows, failures = [], []
    scan = {} if scan is None else scan
    # Page only identifiers outside write transactions. A long busy queue must
    # not monopolize BEGIN IMMEDIATE or starve a later compatible request.
    with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=rw", uri=True, timeout=5)) as db:
        cursor = scan.get("cursor")
        candidates = db.execute("SELECT id,created FROM jobs WHERE state='queued' "
            + ("AND (created>? OR (created=? AND id>?)) " if cursor else "")
            + "ORDER BY created,id LIMIT 64", () if cursor is None else (cursor[0], cursor[0], cursor[1])).fetchall()
    if not candidates:
        scan["cursor"] = None
    for job_id, created in candidates:
        if len(rows) >= limit:
            break
        scan["cursor"] = (created, job_id)
        with transaction() as db:
            row = db.execute("SELECT id,program,argv FROM jobs WHERE id=? AND state='queued'", (job_id,)).fetchone()
            if row is None:
                continue
            try:
                demand = resource_policy.request_for_job(db, row["id"])
                if row["program"] in {getattr(direct_execution, "PROGRAM_V2", "@process-v2"), large_files.PROGRAM} and demand is None:
                    raise ValueError("Native protocol2 requires its immutable resource request.")
                admission = resource_policy.admission(db, row["id"], generation)
                if not admission["admitted"]:
                    assessment = resource_policy.evaluate(resource_policy.status(db), admission["requirements"])
                    # A stale heartbeat or sample does not establish that the node
                    # cannot run the request. Leave the original job queued.
                    if not assessment["eligible"] and assessment["reason"] not in {
                            "worker_unavailable", "observation_unavailable"}:
                        raise ValueError("Declared resources cannot run on this node: " + assessment["reason"])
                    continue
                if not resource_policy.try_claim(db, row["id"], generation):
                    continue
                nonce = resource_policy.claim_nonce(db, row["id"], generation)
                db.execute("INSERT INTO worker_launches VALUES(?,?,?,0)", (row["id"], generation, nonce))
                db.execute("UPDATE jobs SET state='running' WHERE id=? AND state='queued'", (row["id"],))
                rows.append(dict(row))
            except (ValueError, TypeError, KeyError) as error:
                db.execute("UPDATE jobs SET state='failed',finished=? WHERE id=? AND state='queued'", (time.time(), row["id"]))
                if row["program"] in direct_execution.PROGRAMS.values():
                    direct_execution.record_outcome(db, row["id"], "failed", None, "launch_error", False)
                large_files.finish_job(db, row["id"], True, "failed", None)
                failures.append((row["id"], str(error)))
    return rows, failures


def binding_frame_request(stream):
    """One bounded binding request; framed input never needs EOF as a length."""
    import math
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate binding request field.")
            value[key] = item
        return value

    def nonfinite(_):
        raise ValueError("Non-finite binding request number.")

    def number(text):
        value = float(text)
        if not math.isfinite(value):
            raise ValueError("Non-finite binding request number.")
        return value

    raw = wire_framing.read(stream, plan_journal.MAX_REQUEST_BYTES)
    request = json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite, parse_float=number)
    if not isinstance(request, dict) or request.pop("action", None) != "copy-binding":
        raise ValueError("This framed endpoint accepts only copy-binding operations.")
    return request


CORE_RPC_COMMAND = node_ssh.CORE_RPC_COMMAND
PAIRING_PROVIDER = "professional-ticket-provider.json"
PAIRING_OFFER_ACTION = "professional-pairing-offer"
CORE_RPC_ACTIONS = frozenset({
    "list", "start", "status", "read", "stop", "batch", "resources", "process",
    "plan", "capability", "files", "discover", "shell", "large-files", "mobile",
    "copy-runtime", "copy-binding", "copy-metadata", "node-info", "desktop-inspect", PAIRING_OFFER_ACTION,
})


def _read_core_frame(stream, limit):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate Core request field.")
            value[key] = item
        return value

    def finite(text):
        value = float(text)
        if not math.isfinite(value):
            raise ValueError("Non-finite Core request number.")
        return value

    def constant(_text):
        raise ValueError("Non-finite Core request number.")

    raw = wire_framing.read(stream, limit)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=finite, parse_constant=constant)
    except (UnicodeError, RecursionError):
        raise ValueError("Invalid Core JSON request.") from None


def core_rpc_request(stream, original_command):
    """Use the fixed Core purpose and dispatch only destination-authorized RPCs."""
    if original_command != CORE_RPC_COMMAND:
        raise ValueError("Use the fixed Vincula Core JSON command.")
    request = _read_core_frame(stream, direct_execution.MAX_TRANSPORT_BYTES)
    if (not isinstance(request, dict) or type(request.get("action")) is not str
            or request["action"] not in CORE_RPC_ACTIONS):
        raise ValueError("Unknown Core request action.")
    if request["action"] == "node-info" and len(request) != 1:
        raise ValueError("Core node information accepts no parameters.")
    if "expected_core_state_id" in request:
        expected = request["expected_core_state_id"]
        if not isinstance(expected, str) or str(UUID(expected)) != expected:
            raise ValueError("Use a canonical expected Core state UUID.")
    return request


def _core_node_info(catalog):
    if catalog is None or not catalog.is_absolute():
        raise ValueError("Core node information requires a destination catalog.")
    family = "windows" if WINDOWS else "linux"
    try:
        registry = node_registry.load_service(catalog, family, "NUL" if WINDOWS else "/dev/null")
        # A deferred read transaction keeps the identity and worker observation
        # on one database snapshot without taking a write reservation.
        with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=ro", uri=True, timeout=5)) as db, db:
            db.execute("BEGIN")
            state_id = resource_policy.state_id(db)
            access_mode = mode(db)
            native_enabled = direct_execution.support(db)["enabled"]
            worker = resource_policy.worker_status(db)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("Core node information is unavailable.") from None
    return {"protocol_version": 1, "node_id": registry.local_id, "os_family": family,
            "state_id": state_id, "mode": access_mode, "native_execution_enabled": native_enabled,
            "worker": {field: worker[field] for field in ("generation", "protocol_version", "fresh")}
            if worker is not None else None}


def _desktop_script(name):
    root = ROOT.parent / ("Vincula-Desktop" if WINDOWS else "vincula-desktop")
    transfer_storage._directory(root, private=True)
    path = root / name
    with transfer_storage._open(path, private=True):
        return path


def _desktop_deployment(directory):
    with transfer_storage._open(directory / "deployment.json", private=True) as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Invalid desktop deployment metadata.")
    deployment = json.loads(raw)
    if not isinstance(deployment, dict) or deployment.get("enabled") is not True:
        raise ValueError("Enable the optional desktop runtime on the destination.")


def _core_desktop_inspect(info, *, core_catalog=None):
    """Report one optional desktop deployment using the installed owner helper."""
    reply = {key: info[key] for key in ("node_id", "state_id", "os_family")}
    try:
        script = _desktop_script("desktop_node.py")
        _desktop_deployment(script.parent)
    except FileNotFoundError:
        return {**reply, "desktop": {"state": "not_installed"}}
    except (OSError, ValueError):
        return {**reply, "desktop": {"state": "unavailable"}}
    try:
        transfer_storage._directory(script.parent / "control", private=True)
        request = json.dumps({"action": "inspect", "node_id": info["node_id"]}).encode("ascii")
        command = [sys.executable, "-I", "-B", str(script)]
        if core_catalog is not None:
            command.extend(("--core-catalog", str(core_catalog)))
        with TemporaryFile() as output:
            completed = subprocess.run(command, input=request, stdout=output,
                                       stderr=subprocess.DEVNULL, env=node_ssh.environment(), timeout=8,
                                       creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0)
            output.seek(0)
            raw = output.read(4097)
        if completed.returncode != 0 or len(raw) > 4096:
            raise ValueError("Invalid desktop inspector output.")
        observed = json.loads(raw)
        result = observed["result"]
        if (observed.get("ok") is not True or result["node_id"] != info["node_id"]
                or result["family"] != info["os_family"]):
            raise ValueError("The desktop inspector returned a different node.")
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        return {**reply, "desktop": {"state": "unavailable"}}
    return {**reply, "desktop": {"state": "verified"}}


def _bound_controller(key_binding):
    path = transfer_storage._directory(ROOT, private=True) / node_ssh.KEYS_FILE
    _, entries = node_ssh.read_managed_keys(path)
    for controller, entry in entries.items():
        if entry.binding == key_binding:
            return controller
    raise ValueError("This Professional SSH grant is no longer current.")


def _withdraw_core_key(source, catalog, state_id, key_binding):
    if not key_binding or not state_id:
        raise ValueError("Key withdrawal requires a bound Professional SSH grant.")
    request = _read_core_frame(source, 4096)
    controller = _bound_controller(key_binding)
    info = _core_node_info(catalog)
    expected = {"node_id": info["node_id"], "state_id": info["state_id"], "controller_id": controller}
    if state_id != info["state_id"] or request != expected:
        raise ValueError("The SSH withdrawal does not match this grant and Core state.")
    node_ssh.withdraw_managed_key(ROOT, controller, key_binding)
    return {**expected, "withdrawn": True}


def _desktop_state_matches(state_id):
    with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=ro", uri=True, timeout=1)) as db, db:
        db.execute("BEGIN")
        if resource_policy.state_id(db) != state_id:
            raise ValueError("The destination Core state changed.")


def core_desktop_serve(source, output, catalog, state_id, key_binding):
    """Enter one desktop purpose through an authorized Core state and key."""
    limit = 64 * 1024 - 512
    failure = {"ok": False, "error": "The fixed Core desktop request was refused."}
    one_shot = False
    try:
        request = _read_core_frame(source, limit)
        one_shot = isinstance(request, dict) and "request" in request
        payload = request["request" if one_shot else "binding"]
        fields = {"expected_core_state_id", "request" if one_shot else "binding"}
        if not state_id or not key_binding or request.keys() != fields or request["expected_core_state_id"] != state_id:
            raise ValueError("Desktop control requires the original Core state UUID.")

        def authorize():
            controller = _bound_controller(key_binding)
            _desktop_state_matches(state_id)
            return controller

        origin_id = authorize()
        if one_shot:
            info = _core_node_info(catalog)
            if info["node_id"] != payload["node_id"]:
                raise ValueError("The desktop request belongs to another node.")
            script = _desktop_script("desktop_node.py")
            _desktop_deployment(script.parent)
            node = runpy.run_path(str(script))
            pairing = node["PairedOrigin"](key_binding, origin_id, catalog)
            result = node["execute"](payload, pairing=pairing)
            raw = json.dumps(result, ensure_ascii=True, allow_nan=False).encode("ascii")
            if len(raw) > 65536:
                raise ValueError("Desktop node response too large.")
            output.write(raw)
            output.flush()
            return

        mode = payload["mode"]
        if mode not in ("control", "stop", "status"):
            raise ValueError("Invalid Core desktop channel purpose.")
        script = _desktop_script("desktop_ssh.py")
        desktop = runpy.run_path(str(script))
        session = None
        if mode == "control":
            if _core_node_info(catalog)["node_id"] != payload["node_id"]:
                raise ValueError("The desktop binding belongs to another node.")
            _desktop_deployment(script.parent)
            node = runpy.run_path(str(_desktop_script("desktop_node.py")))
            session = node["paired_session"](payload, key_binding)
            registry_path = node["catalog_path"](catalog)
        else:
            registry_path = desktop["default_registry_path"](configured=False)

        def authorize_message(message):
            authorize()
            if session is not None and isinstance(message, dict) and message.get("action") == "prepare":
                if message["plan"]["commands"] != [session["command"]]:
                    raise ValueError("The desktop request differs from the prepared managed command.")

        desktop["serve"](source, output, desktop["default_directory"](), registry_path,
                         mode=mode, initial_binding=payload, authorize=authorize_message,
                         session_layout=session.get("desktop") if session is not None else None)
        return
    except (OSError, ValueError, KeyError, TypeError, RecursionError, ImportError,
            sqlite3.Error, subprocess.SubprocessError):
        raw = json.dumps(failure, ensure_ascii=True).encode("ascii")
        output.write(raw if one_shot else wire_framing.pack(raw, limit))
        output.flush()


def large_files_serve(source, output, *, require_core_state=False, state_id=None, key_binding=None, wrapped=False):
    body = b""
    try:
        if wrapped:
            source = io.BytesIO(transfer_wire.read_transport_packet(source))
        header = transfer_wire.read_header(source)
        request = header["metadata"]
        action = request.pop("action", None)
        if action != "large-files" and not (require_core_state and action == "file-stage"):
            raise ValueError("This binary entrypoint does not accept that file operation.")
        expected = request.pop("expected_core_state_id", None)
        if require_core_state:
            if state_id is None or expected != state_id:
                raise ValueError("The destination Core state changed. Reverify the node before retrying.")
            if key_binding is not None:
                _bound_controller(key_binding)
        elif expected is not None:
            raise ValueError("The legacy binary entrypoint does not accept a Core state binding.")
        payload = transfer_wire.read_payload(source, header)
        if wrapped and source.read(1):
            raise ValueError("Unexpected trailing data in the binary frame.")
        token = _EXPECTED_CORE_STATE.set(state_id)
        try:
            if action == "file-stage":
                result, body = file_stage_block(payload=payload, **request)
            else:
                result, body = large_files.dispatch(LOCAL_RUNTIME, payload=payload, **request)
        finally:
            _EXPECTED_CORE_STATE.reset(token)
        reply = {"result": result}
    except OSError:
        reply = {"error": "File storage is unavailable; preserve the transfer handle and check its status."}
    except (ValueError, KeyError, TypeError, sqlite3.Error, RuntimeError) as error:
        reply = {"error": str(error)}
    transfer_wire.write(output, reply, body)


def _core_pairing_offer(request, source, output, catalog, state_id, key_binding):
    """Issue a one-time ticket only for a locally designated Core controller."""
    from hashlib import sha256

    if (not key_binding or not state_id or request.keys() != {"action", "expected_core_state_id", "node_id"}
            or request["expected_core_state_id"] != state_id):
        raise ValueError("A delegated ticket requires a bound Core state and SSH identity.")
    initiator = _bound_controller(key_binding)
    observed = _core_node_info(catalog)
    if observed["state_id"] != state_id or observed["node_id"] != request["node_id"]:
        raise ValueError("The delegated ticket names a different Core controller.")
    folder = transfer_storage._directory(ROOT, private=True)
    with transfer_storage._open(folder / PAIRING_PROVIDER, private=True) as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("The local ticket provider configuration is too large.")
    settings = json.loads(raw)
    if (not isinstance(settings, dict) or type(settings.get("version")) is not int or settings["version"] != 1
            or type(settings.get("initiators")) is not list or initiator not in settings["initiators"]
            or settings.get("catalog") != str(catalog)):
        raise ValueError("The owner has not enabled ticket delegation for this initiator.")

    script = Path(settings["release"]) / "agent/professional_desktop.py"
    python = Path(settings["python"])
    if not script.is_absolute() or script.resolve(strict=True) != script or not python.is_absolute():
        raise ValueError("The local ticket provider paths are invalid.")
    with transfer_storage._open(script) as stream:
        script_data = stream.read(1024 * 1024 + 1)
    if sha256(script_data).hexdigest() != settings["entrypoint_sha256"]:
        raise ValueError("The locally approved ticket provider changed.")
    with subprocess.Popen([str(python), "-I", "-B", str(script), "serve-ticket", "--initiator", initiator],
                          stdin=source, stdout=output, stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0) as child:
        try:
            child.wait(timeout=240)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)


def core_rpc_serve(source, output, original_command, *, catalog=None, state_id=None, key_binding=None, wrapped_transfer=False):
    """Dispatch exactly once; a lost reply must be read/retried by original ID.

    Never initialize a missing runtime, approve a request, or restart a worker.
    Binary transfer blocks use a distinct fixed command and the transfer frames.
    """
    if original_command == node_ssh.CORE_TRANSFER_COMMAND:
        large_files_serve(source, output, require_core_state=True, state_id=state_id,
                          key_binding=key_binding, wrapped=wrapped_transfer)
        return
    if original_command == node_ssh.CORE_DESKTOP_COMMAND:
        core_desktop_serve(source, output, catalog, state_id, key_binding)
        return
    try:
        if original_command == node_ssh.CORE_WITHDRAW_COMMAND:
            result = _withdraw_core_key(source, catalog, state_id, key_binding)
        else:
            request = core_rpc_request(source, original_command)
            if request["action"] == PAIRING_OFFER_ACTION:
                _core_pairing_offer(request, source, output, catalog, state_id, key_binding)
                return
            result = _dispatch_core_request(request, catalog, state_id, key_binding)
        reply = {"result": result}
    except (ValueError, KeyError, TypeError, sqlite3.Error, OSError, RuntimeError) as error:
        reply = {"error": str(error)}
    try:
        raw = json.dumps(reply, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        raw = b'{"error":"Core response could not be encoded; inspect the original request ID."}'
    if len(raw) + 1 > direct_execution.MAX_RESPONSE_BYTES:
        raw = b'{"error":"Core response exceeds its size limit; inspect the original request ID."}'
    output.write(raw + b"\n")


def _dispatch_core_request(request, catalog, state_id, key_binding):
    if key_binding is not None:
        _bound_controller(key_binding)
    if request["action"] in ("node-info", "desktop-inspect"):
        desktop = request["action"] == "desktop-inspect"
        if desktop and (set(request) != {"action", "expected_core_state_id"} or state_id is None
                        or request["expected_core_state_id"] != state_id):
            raise ValueError("Desktop inspection requires the original Core state UUID.")
        result = _core_node_info(catalog)
        if state_id is not None and result["state_id"] != state_id:
            raise ValueError("The destination Core state changed. Reauthorize this route locally.")
        return _core_desktop_inspect(result, core_catalog=catalog) if desktop else result
    expected = request.pop("expected_core_state_id", None)
    if state_id is not None and expected not in (None, state_id):
        raise ValueError("The destination Core state changed. Reverify the node before retrying.")
    binding = _EXPECTED_CORE_STATE.set(state_id if state_id is not None else expected)
    try:
        if (key_binding is not None and state_id is not None and catalog is not None
                and request["action"] == "copy-binding" and request.get("operation") == "prepare"):
            request.pop("action")
            request.pop("operation")
            return copy_endpoint_runtime.paired_prepare(LOCAL_RUNTIME, catalog, **request)
        return dispatch(**request)
    finally:
        _EXPECTED_CORE_STATE.reset(binding)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "worker", "shutdown", "pending"):
        commands.add_parser(name)
    commands.add_parser("mode").add_argument("mode", choices=("ask", "full"))
    resource_config = commands.add_parser("resource-policy", help="Operator-only resource policy JSON file.")
    resource_config.add_argument("file", type=Path)
    resource_config.add_argument("--expected-revision")
    file_config = commands.add_parser("large-files-policy", help="Operator-only large-file policy JSON.")
    file_config.add_argument("file", type=Path)
    file_config.add_argument("--expected-revision")
    copy_config = commands.add_parser("large-copy-policy", help="Operator-only copy metadata policy JSON.")
    copy_config.add_argument("file", type=Path)
    copy_config.add_argument("--expected-revision")
    io_config = commands.add_parser("copy-runtime-policy", help="Operator-only autonomous I/O policy JSON.")
    io_config.add_argument("file", type=Path)
    io_config.add_argument("--expected-revision")
    commands.add_parser("copy-runtime", help="Explicit enqueue/read/Stop JSON; never policy or cleanup assertions.").add_argument("file", type=Path)
    commands.add_parser("large-copy-pending")
    for name in ("large-copy-approve", "large-copy-deny"):
        approval = commands.add_parser(name)
        approval.add_argument("id")
        approval.add_argument("--sha256", required=True)
        approval.add_argument("--epoch", required=True, type=int)
        approval.add_argument("--state-id", required=True)
    commands.add_parser("large-copy-emergency-stop").add_argument("id")
    commands.add_parser("large-copy-metadata", help="Prepare/read/fence metadata only; no copy execution.").add_argument("file", type=Path)
    binding_config = commands.add_parser("copy-binding-policy", help="Operator-only receiving binding policy JSON.")
    binding_config.add_argument("file", type=Path)
    binding_config.add_argument("--expected-revision")
    commands.add_parser("copy-binding-pending")
    for name in ("copy-binding-approve", "copy-binding-deny"):
        approval = commands.add_parser(name)
        approval.add_argument("id")
        approval.add_argument("--sha256", required=True)
        approval.add_argument("--binding-revision", required=True, type=int)
    commands.add_parser("copy-binding-emergency-stop").add_argument("id")
    commands.add_parser("large-files-pending")
    for name in ("large-files-approve", "large-files-deny"):
        approval = commands.add_parser(name)
        approval.add_argument("id")
        approval.add_argument("--sha256")
    commands.add_parser("resource-status", help="Read destination-local admission and held cleanup claims.")
    register = commands.add_parser("register")
    register.add_argument("name")
    register.add_argument("argv", nargs=argparse.REMAINDER)
    commands.add_parser("remove").add_argument("name")
    for name in ("approve", "deny"):
        approval = commands.add_parser(name)
        approval.add_argument("id")
        approval.add_argument("--sha256", help="Digest of the reviewed native process manifest.")
    commands.add_parser("process-access").add_argument("access", choices=("enable", "disable"))
    grant = commands.add_parser("files-grant")
    grant.add_argument("alias")
    grant.add_argument("directory")
    grant.add_argument("--write", action="store_true")
    commands.add_parser("files-revoke").add_argument("alias")
    commands.add_parser("capability-register", help="Register a capability from a JSON manifest on stdin.")
    commands.add_parser("capability-revoke").add_argument("id")
    commands.add_parser("files-pending")
    for name in ("files-approve", "files-deny"):
        commands.add_parser(name).add_argument("id")
    commands.add_parser("rpc").add_argument("payload")
    commands.add_parser("journal-stdin")
    commands.add_parser("journal-framed-stdin")
    commands.add_parser("process-stdin")
    core = commands.add_parser("core-stdin", help="Fixed-purpose framed Core RPC; no owner CLI operations.")
    core.add_argument("--catalog", type=Path, help="Destination-local catalog for node identity and desktop inspection.")
    core.add_argument("--state-id", type=UUID, help="Bind a forced SSH authorization to this runtime state.")
    core.add_argument("--key-binding", type=UUID, help="Bind the forced SSH command to an owner-managed key.")
    core.add_argument("--windows-transfer-envelope", action="store_true", help=argparse.SUPPRESS)
    commands.add_parser("large-files-stdin")
    commands.add_parser("copy-binding-framed-stdin")
    args = parser.parse_args()
    if args.command in {"resource-policy", "large-files-policy", "large-copy-policy", "large-copy-metadata", "copy-binding-policy", "copy-runtime-policy", "copy-runtime"}:
        with args.file.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            parser.error("The local JSON document exceeds 16 KiB.")
        args.document = json.loads(raw)
    if args.command == "core-stdin":
        core_rpc_serve(sys.stdin.buffer, sys.stdout.buffer, os.environ.get("SSH_ORIGINAL_COMMAND"),
                       catalog=args.catalog, state_id=str(args.state_id) if args.state_id is not None else None,
                       key_binding=str(args.key_binding) if args.key_binding is not None else None,
                       wrapped_transfer=args.windows_transfer_envelope)
    elif args.command == "init":
        initialize()
    elif args.command == "worker":
        work()
    elif args.command == "shutdown":
        (ROOT / "worker.stop").touch()
    elif args.command == "large-copy-metadata":
        if not isinstance(args.document, dict):
            parser.error("Use a metadata operation JSON object.")
        print(json.dumps(large_copy_runtime.dispatch(LOCAL_RUNTIME, **args.document)))
    elif args.command == "copy-runtime":
        if not isinstance(args.document, dict):
            parser.error("Use a copy runtime operation JSON object.")
        print(json.dumps(copy_runtime_api.dispatch(LOCAL_RUNTIME, **args.document)))
    elif args.command == "copy-binding-framed-stdin":
        try:
            request = binding_frame_request(sys.stdin.buffer)
            reply = {"result": copy_endpoint_runtime.dispatch(LOCAL_RUNTIME, **request)}
        except (ValueError, KeyError, TypeError, sqlite3.Error, OSError, RuntimeError) as error:
            reply = {"error": str(error)}
        raw = json.dumps(reply, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(raw) > direct_execution.MAX_RESPONSE_BYTES:
            raw = b'{"error":"Copy binding response exceeds its size limit."}'
        sys.stdout.buffer.write(raw + b"\n")
    elif args.command == "large-files-stdin":
        large_files_serve(sys.stdin.buffer, sys.stdout.buffer)
    elif args.command == "capability-register":
        raw = sys.stdin.buffer.read(capabilities.MAX_MANIFEST_BYTES + 1)
        if len(raw) > capabilities.MAX_MANIFEST_BYTES:
            parser.error("The capability manifest exceeds 16 KiB.")
        try:
            manifest = json.loads(raw)
            with transaction() as db:
                capabilities.register(db, files, manifest)
        except (OSError, ValueError, TypeError) as error:
            parser.error(str(error))
    elif args.command in {"rpc", "journal-stdin", "journal-framed-stdin", "process-stdin"}:
        try:
            if args.command in {"journal-stdin", "journal-framed-stdin", "process-stdin"}:
                maximum = (plan_journal.MAX_REQUEST_BYTES if args.command != "process-stdin"
                           else direct_execution.MAX_TRANSPORT_BYTES)
                raw = (sys.stdin.buffer.read(maximum + 1) if args.command == "journal-stdin"
                       else wire_framing.read(sys.stdin.buffer, maximum))
                if len(raw) > maximum:
                    raise ValueError("Plan journal request exceeds its size limit." if args.command == "journal-stdin"
                                     else "The process stdin request exceeds its size limit.")
                request = json.loads(raw)
                action = "process" if args.command == "process-stdin" else "plan"
                if not isinstance(request, dict) or request.get("action") != action:
                    raise ValueError("The journal stdin protocol accepts only plan operations." if action == "plan"
                                     else "The process stdin protocol accepts only process operations.")
            else:
                request = json.loads(base64.b64decode(args.payload, validate=True))
            result = {"result": dispatch(**request)}
        except (ValueError, KeyError, TypeError, sqlite3.Error, OSError) as error:
            result = {"error": str(error)}
        if args.command in {"process-stdin", "journal-framed-stdin"}:
            sys.stdout.buffer.write(json.dumps(result, ensure_ascii=False).encode("utf-8") + b"\n")
        else:
            print(json.dumps(result))
    else:
        operator(args)


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "_supervise_io" and not WINDOWS:
        ROOT = Path.cwd()
        DATABASE = ROOT / "jobs.sqlite3"
        sys.exit(supervise_io_linux(int(sys.argv[2]), int(sys.argv[3]), *sys.argv[4:]))
    elif len(sys.argv) == 5 and sys.argv[1] == "_copy_run" and not WINDOWS:
        ROOT = Path.cwd()
        DATABASE = ROOT / "jobs.sqlite3"
        for value in sys.argv[2:4]:
            if not isinstance(value, str) or str(UUID(value)) != value:
                raise ValueError("Use canonical I/O helper identities.")
        _io_digest(sys.argv[4])
        result = load_adapter("copy_controller").run_local(ROOT, *sys.argv[2:])
        if type(result) is not int:
            raise ValueError("The fixed I/O helper must return an integer exit code.")
        sys.exit(result)
    elif len(sys.argv) in {4, 7} and sys.argv[1] == "_supervise" and not WINDOWS:
        # Internal children are started only with the worker's fixed private cwd.
        ROOT = Path.cwd()
        DATABASE = ROOT / "jobs.sqlite3"
        claim = (None if len(sys.argv) == 4 else dict(zip(
            ("generation", "job_id", "cleanup_nonce"), sys.argv[4:])))
        sys.exit(supervise_linux(int(sys.argv[2]), int(sys.argv[3]), claim))
    elif len(sys.argv) in {5, 8} and sys.argv[1] == "_windows_supervise" and WINDOWS:
        ROOT = Path.cwd()
        DATABASE = ROOT / "jobs.sqlite3"
        claim = (None if len(sys.argv) == 5 else dict(zip(
            ("generation", "job_id", "cleanup_nonce"), sys.argv[5:])))
        sys.exit(windows_supervise(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], claim))
    elif sys.argv[1:] == ["_launch"] and WINDOWS:
        import ctypes
        code = windows_launch(json.load(sys.stdin))
        ctypes.windll.kernel32.ExitProcess(ctypes.c_uint32(code))
    elif len(sys.argv) == 5 and sys.argv[1] == "_terminal_launch" and WINDOWS:
        ROOT = Path.cwd().parent
        DATABASE = ROOT / "jobs.sqlite3"
        claim = dict(zip(("generation", "job_id", "cleanup_nonce"), sys.argv[2:]))
        sys.exit(windows_terminal_launch(json.load(sys.stdin), claim))
    else:
        main()
