# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Owner-side admission fence for a Core worker replacement."""

from contextlib import ExitStack, closing, contextmanager
import json
import os
import sqlite3
import stat
from uuid import UUID

import core_service
import core_upgrade
import jobs
from linux_install import canonical, publish_record, require
import resource_policy
import transfer_storage as storage


CUSTODY = {
    "large-file-locks": "large_file_endpoints",
    "copy-io/controllers": "large_copy_controllers",
    "file-transfer-locks": "file_transfers",
}
LIVE_TABLES = {*core_service.ATTESTATIONS, "resource_worker", "worker_environment", "resource_worker_stops", "terminal_worker"}
RECORD_LIMIT = 32 * 1024 * 1024


def read_record(directory, name, *, optional=False):
    path = directory / name
    try:
        with storage._open(path, private=True) as stream:
            raw = stream.read(RECORD_LIMIT + 1)
    except FileNotFoundError:
        require(optional and not os.path.lexists(path), f"The original {name} is unavailable.")
        return None
    require(len(raw) <= RECORD_LIMIT, f"The maintenance record {name} exceeds its byte limit.")
    value = json.loads(raw)
    require(isinstance(value, dict) and canonical(value) == raw, f"The maintenance record {name} is invalid.")
    return value


def _idle(db):
    require(not db.execute("SELECT 1 FROM jobs WHERE state IN ('pending','queued','running','stopping')").fetchone(),
            "Active or queued jobs prevent worker maintenance.")
    require(not db.execute("SELECT 1 FROM resource_claims WHERE released IS NULL").fetchone(),
            "Unreleased job claims prevent worker maintenance.")
    require(not db.execute("SELECT 1 FROM file_requests WHERE state IN ('pending','approved')").fetchone(),
            "Incomplete file requests prevent worker maintenance.")
    require(not core_service.large_file_busy(db) and not core_service.copy_io_busy(db),
            "Active or unconfirmed file or copy work prevents worker maintenance.")


def _durable_rows(db):
    return {name: digest for name, digest in core_upgrade._rows(db).items() if name not in LIVE_TABLES}


def _gates(db):
    return dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger' "
                           "AND name GLOB 'vincula_maintenance_*'"))


def _retirements(db):
    return dict(db.execute("SELECT generation,stopped FROM resource_worker_stops"))


def _original_attestations(db, generation):
    observed = core_service.attestation_snapshots(db)
    for table, snapshot in observed.items():
        if jobs.WINDOWS and table == "copy_io_workers":
            continue
        require(snapshot is not None, "An original worker attestation table is missing.")
        row = next((row for row in snapshot["rows"] if row[0] == generation), None)
        capability = core_service.validate_io_capability(row[-2]) if row and table == "copy_io_workers" else None
        require(row and core_service.file_worker_fresh(snapshot, expected_capability=capability),
                "The original worker's file or copy attestation is unavailable.")
    return observed


def _predecessor_attestations(db, generation, stopped_windows):
    worker = resource_policy.worker_status(db)
    require(worker and worker["generation"] == generation, "The original worker is unavailable or changed.")
    if stopped_windows:
        require(jobs.WINDOWS and not worker["fresh"], "The stopped Windows worker published a fresh heartbeat.")
        # The caller holds the free worker lock and has checked the native task.
        # Persist retirement only after the durable claims and I/O checks pass.
        resource_policy.worker_stopped(db, generation)
        return core_service.attestation_snapshots(db)
    require(worker["fresh"] and worker["observation_fresh"], "The original worker is unavailable or changed.")
    return _original_attestations(db, generation)


def _preserve_attestations(db, record, generation, expected_capability):
    successor = generation != record["original_generation"]
    before_retirements, after_retirements = record["retirements"], _retirements(db)
    original = record["original_generation"]
    added = {original} if successor else set()
    require(after_retirements.keys() == before_retirements.keys() | added
            and all(after_retirements[key] == value for key, value in before_retirements.items()),
            "The original worker's retirement or the retirement history is unconfirmed.")
    after = core_service.attestation_snapshots(db)
    for table, (label, _) in core_service.ATTESTATIONS.items():
        before, current = record["attestations"][table], after[table]
        if jobs.WINDOWS and table == "copy_io_workers":
            require(before["rows"] == current["rows"] and before["state_id"] == current["state_id"],
                    "Windows copy I/O attestation history changed.")
        elif successor:
            # The predecessor may have published its last seen timestamp after
            # the fence was acquired. Preserve the rest of each original row.
            last_seen = {row[0]: row for row in current["rows"]}
            adjusted = dict(before)
            adjusted["rows"] = list(before["rows"])
            for index, row in enumerate(adjusted["rows"]):
                if row[0] == original and not before["retired"]:
                    final = last_seen.get(original)
                    require(final and final[:-1] == row[:-1] and final[-1] >= row[-1],
                            "Predecessor attestation identity or history changed.")
                    adjusted["rows"][index] = final
            core_service.preserve_worker_attestations(adjusted, current, successor=True, label=label,
                expected_generation=generation, expected_capability=expected_capability)
        else:
            core_service.preserve_worker_attestations(before, current, label=label)


class AdmissionFence:
    """Keep admission closed until an explicitly selected worker is ready."""

    def __init__(self, root, receipt_directory, operation_id):
        require(isinstance(operation_id, str) and str(UUID(operation_id)) == operation_id,
                "Use a canonical maintenance operation UUID.")
        self.root = storage._directory(root, private=True)
        self.database = self.root / "jobs.sqlite3"
        self.directory = storage._directory(receipt_directory, private=True)
        self.operation_id = operation_id
        self.stack = ExitStack()
        self.record = None
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_failure):
        self.closed = True
        self.stack.close()  # Any committed admission fence remains in the database.

    def lock_operation(self):
        self._lock(self.stack, self.directory / "activation.lock", create=True)

    def _identity(self):
        # Do not open and close a second descriptor on the SQLite database:
        # the POSIX process can lose its SQLite locks when that fd closes.
        storage._directory(self.root, private=True)
        info = storage._safe(self.database.lstat())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and (jobs.WINDOWS or info.st_uid == os.getuid()), "The maintenance database is unsafe.")
        if jobs.WINDOWS:
            storage._windows_security(self.database)
        return [str(info.st_dev), str(info.st_ino)]

    @contextmanager
    def _transaction(self):
        require(not self.closed, "The original custody handles have been released.")
        identity = self._identity()
        if self.record is not None:
            require(identity == self.record["database_identity"], "The maintenance database was replaced.")
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=rw", uri=True, timeout=3)) as db:
            with db:
                # Legacy databases use a rollback journal. Reserve the
                # commit lock before recording an intent, so a concurrent
                # reader can only delay entry, not publication.
                db.execute("BEGIN EXCLUSIVE")
                require(self._identity() == identity, "The database changed while opening maintenance.")
                yield db, identity
                require(self._identity() == identity, "The database changed during maintenance.")

    def _lock(self, stack, path, *, create=False):
        try:
            stream = stack.enter_context(storage._open(path, private=jobs.WINDOWS, write=True))
        except FileNotFoundError:
            if not create:
                raise
            try:
                stream = stack.enter_context(storage._open(path, private=True, create=True, write=True))
            except FileExistsError:
                stream = stack.enter_context(storage._open(path, private=jobs.WINDOWS, write=True))
        info = os.fstat(stream.fileno())
        require(info.st_nlink == 1 and (jobs.WINDOWS or info.st_uid == os.getuid()),
                "The transfer custody lock belongs to a different owner or is linked.")
        if jobs.WINDOWS:
            import msvcrt

            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(info, path.lstat()), "The transfer custody lock was replaced.")

    def _retain_custody(self, db):
        for relative, table in CUSTODY.items():
            path = self.root / relative
            keys = {key for (key,) in db.execute(f"SELECT id FROM {table}")}
            if not keys and not os.path.lexists(path):
                continue
            directory = storage._directory(path, private=True, create=True)
            for entry in directory.iterdir():
                require(entry.suffix == ".lock", "Unexpected transfer custody file.")
                keys.add(entry.stem)
            for key in sorted(keys):
                require(str(UUID(key)) == key, "Noncanonical transfer custody lock.")
                self._lock(self.stack, directory / (key + ".lock"), create=True)

    def acquire(self, expected_generation, *, migration=None, stopped_windows=False):
        require(self.record is None and not os.path.lexists(self.directory / "admission-intent.json"),
                "Use a new receipt directory for each maintenance operation.")
        with ExitStack() as worker_lock, self._transaction() as (db, identity):
            _idle(db)
            require(not _gates(db), "An existing maintenance operation requires reconciliation.")
            if stopped_windows:
                self._lock(worker_lock, self.root / "worker.lock")
            attestations = _predecessor_attestations(db, expected_generation, stopped_windows)
            self._retain_custody(db)
            added_schema = core_upgrade.apply_additive_migration(db, migration) if migration is not None else []
            state = resource_policy.state_id(db)
            rows, schema = _durable_rows(db), core_upgrade._schema(db)
            gates = {}
            # Prevent job/file admission as well as plan and policy writes
            # between the idle check, the handover and the preservation proof.
            for index, table in enumerate(sorted(set(rows) - {"sqlite_sequence"})):
                table_identifier = '"' + table.replace('"', '""') + '"'
                for event in ("INSERT", "UPDATE", "DELETE"):
                    name = f"vincula_maintenance_{UUID(self.operation_id).hex}_{index}_{event.lower()}"
                    sql = f"CREATE TRIGGER {name} BEFORE {event} ON {table_identifier} " \
                          "BEGIN SELECT RAISE(ABORT, 'VINCULA_MAINTENANCE retry_same_uuid'); END"
                    db.execute(sql)
                    gates[name] = sql
            record = {"operation_id": self.operation_id, "database_identity": identity, "state_id": state,
                      "original_generation": expected_generation, "durable_rows": rows,
                      "schema": [[*key, value] for key, value in sorted(schema.items())], "gates": gates,
                      "retirements": _retirements(db), "attestations": attestations, "added_schema": added_schema}
            if stopped_windows:
                record["stopped_windows"] = True
            publish_record(self.directory / "admission-intent.json", record)
        self.record = record
        publish_record(self.directory / "admission-closed.json", record)
        return record

    def resume(self):
        require(self.record is None, "Select a new handle for the interrupted operation.")
        record = read_record(self.directory, "admission-intent.json")
        require(record["operation_id"] == self.operation_id, "The maintenance record belongs to another operation.")
        committed = read_record(self.directory, "admission-closed.json", optional=True)
        require(committed is None or committed == record, "The original admission records differ.")
        self.record = record
        with self._transaction() as (db, _identity):
            require(record["gates"], "The maintenance record has no admission triggers.")
            if not _gates(db):
                require(resource_policy.state_id(db) == record["state_id"], "The runtime's identity changed.")
                return False
            self._verify_closed(db)
            self._retain_custody(db)
        publish_record(self.directory / "admission-closed.json", record)
        return True

    def _verify_closed(self, db):
        require(self.record is not None, "Use the original admission fence.")
        record = self.record
        require(_gates(db) == record["gates"], "The operation's admission triggers changed.")
        schema = {key: value for key, value in core_upgrade._schema(db).items()
                  if not (key[0] == "trigger" and key[1] in record["gates"])}
        require([[*key, value] for key, value in sorted(schema.items())] == record["schema"],
                "The schema changed outside the admission fence.")
        require(_durable_rows(db) == record["durable_rows"], "Durable state changed during maintenance.")
        _idle(db)
        require(resource_policy.state_id(db) == record["state_id"], "The runtime's identity changed.")

    @contextmanager
    def hold_for_publication(self):
        """Retain the real worker lock while helper names are being replaced."""
        with ExitStack() as custody, self._transaction() as (db, _identity):
            self._verify_closed(db)
            self._lock(custody, self.root / "worker.lock")
            worker = resource_policy.worker_status(db)
            require(worker and worker["stopped"]
                    and self.record["original_generation"] in _retirements(db),
                    "The worker's retirement must be confirmed before replacing helpers.")
            yield
            self._verify_closed(db)

    def release(self, expected_generation, *, expected_capability=None, stopped_windows=False):
        with ExitStack() as worker_lock, self._transaction() as (db, _identity):
            self._verify_closed(db)
            record = self.record
            if stopped_windows:
                self._lock(worker_lock, self.root / "worker.lock")
            worker = resource_policy.worker_status(db)
            require(worker and worker["generation"] == expected_generation,
                    "The selected worker is unavailable or changed.")
            if stopped_windows:
                require(jobs.WINDOWS and record.get("stopped_windows") and worker["stopped"]
                        and expected_generation == record["original_generation"],
                        "The original stopped Windows worker changed.")
            else:
                require(worker["fresh"] and worker["observation_fresh"], "The selected worker is unavailable or changed.")
            _preserve_attestations(db, record, expected_generation, expected_capability)
            for name in record["gates"]:
                db.execute("DROP TRIGGER " + name)
        released = {"state_id": record["state_id"], "generation": expected_generation, "admission_reopened": True}
        publish_record(self.directory / "admission-reopened.json", released)
        return released
