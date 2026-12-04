# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Stage an approved Core release and rehearse its schema on a private copy."""

import argparse
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
from time import monotonic
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
import linux_install
import local_setup
import node_registry
import nodes
import transfer_storage as storage


BACKUP_SECONDS = 45
require = linux_install.require


def _schema(db):
    return {(kind, name): sql for kind, name, sql in db.execute(
        "SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}


def _rows(db):
    """Hash ordered table data on the copy, without exposing job arguments or logs."""
    digests = {}
    for (name,) in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND (name NOT LIKE 'sqlite_%' OR name='sqlite_sequence')"):
        quoted = '"' + name.replace('"', '""') + '"'
        columns = db.execute(f"SELECT * FROM {quoted} LIMIT 0").description
        order = ",".join(str(number) for number in range(1, len(columns) + 1))
        digest = sha256()
        for row in db.execute(f"SELECT * FROM {quoted} ORDER BY {order}"):
            digest.update(repr(row).encode("utf-8") + b"\n")
        digests[name] = digest.hexdigest()
    return digests


def _worker_state(db):
    return {"state_id": jobs.resource_policy.state_id(db), "mode": jobs.mode(db),
            "native_execution_enabled": jobs.direct_execution.support(db)["enabled"],
            "activity": dict(db.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state")),
            "worker_generation": db.execute("SELECT generation FROM resource_worker WHERE id=1").fetchone()}


def _rehearse(database, directory):
    scratch = directory / (".rehearsal-" + uuid4().hex)
    storage._make_directory(scratch)
    try:
        candidate = scratch / "jobs.sqlite3"
        with storage._open(candidate, create=True, write=True, private=True):
            pass
        deadline = monotonic() + BACKUP_SECONDS

        def progress(_code, _remaining, _total):
            if monotonic() > deadline:
                raise TimeoutError("The live database could not be copied within the rehearsal window.")

        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as source, \
                closing(sqlite3.connect(candidate, timeout=3)) as snapshot:
            source.execute("PRAGMA query_only=ON")
            source.backup(snapshot, pages=128, progress=progress)
            snapshot.execute("BEGIN IMMEDIATE")
            schema, before, state = _schema(snapshot), _rows(snapshot), _worker_state(snapshot)
            try:
                snapshot.set_authorizer(jobs._schema_authorizer)
                try:
                    for statement in jobs.schema_statements():
                        snapshot.execute(statement)
                finally:
                    snapshot.set_authorizer(lambda *_details: sqlite3.SQLITE_OK)
                after_schema, after = _schema(snapshot), _rows(snapshot)
                require(all(after_schema.get(entry) == sql for entry, sql in schema.items()),
                        "The candidate changes an existing SQL definition. Review the migration before activation.")
                require(all(after.get(table) == digest for table, digest in before.items()),
                        "The candidate changes existing database rows. Review the migration before activation.")
                require(_worker_state(snapshot) == state, "The rehearsal changed the identity or worker policy.")
                snapshot.commit()
            finally:
                if snapshot.in_transaction:
                    snapshot.rollback()
            require(snapshot.execute("PRAGMA quick_check").fetchall() == [("ok",)],
                    "The rehearsed database did not pass SQLite's consistency check.")
        generation = state.pop("worker_generation")
        state["worker_generation"] = generation[0] if generation is not None else None
        additions = sorted(after_schema.keys() - schema.keys())
        return {**state, "existing_tables_preserved": len(before),
                "added_schema": [list(entry) for entry in additions],
                "added_schema_definitions": [[*entry, after_schema[entry]] for entry in additions]}
    finally:
        shutil.rmtree(scratch)


def additive_migration(rehearsal, manifest):
    """Resolve rehearsed additions against the migration shipped by this CLI."""
    additions = rehearsal["added_schema"]
    if not additions:
        return None
    requested = {tuple(entry) for entry in additions}
    definitions = {}
    for module, schema in ((jobs.direct_execution, jobs.direct_execution.TERMINAL_SCHEMA),
                           (jobs.copy_io_state, jobs.copy_io_state.RESERVATION_HISTORY_SCHEMA)):
        with closing(sqlite3.connect(":memory:")) as example:
            example.executescript(schema)
            registered = _schema(example)
        if requested & registered.keys():
            path = Path(module.__file__)
            expected = manifest["files"]["agent/" + path.name]["sha256"]
            require(expected == sha256(path.read_bytes()).hexdigest(),
                    "Use the activation command shipped with the selected migration release.")
            definitions.update(registered)
    require(len(requested) == len(additions) and requested <= definitions.keys(),
            "The rehearsal contains a schema addition this activation does not support.")
    require(rehearsal["added_schema_definitions"] == [[*key, definitions[key]] for key in sorted(requested)],
            "The rehearsed SQL differs from the registered migration.")
    return definitions, requested


def apply_additive_migration(db, migration):
    """Apply the registered SQL within the original admission transaction."""
    definitions, requested = migration
    before_schema, before_rows = _schema(db), _rows(db)
    require(definitions.keys() - before_schema.keys() == requested
            and all(before_schema[key] == definitions[key] for key in definitions.keys() & before_schema.keys()),
            "The registered schema changed after rehearsal.")
    # Tables precede indexes. Every definition comes from the registered, pinned migration.
    for key in sorted(requested, key=lambda key: (key[0] != "table", key)):
        db.execute(definitions[key])
    require(_schema(db) == before_schema | definitions, "The additive migration changed other schema objects.")
    after_rows = _rows(db)
    require(all(after_rows.get(table) == digest for table, digest in before_rows.items()),
            "The additive migration changed existing data.")
    require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)],
            "The migrated database did not pass SQLite's consistency check.")
    return [list(key) for key in sorted(requested)]


@contextmanager
def _read_runtime_file(path):
    root = storage._directory(path.parent, private=True)
    if jobs.WINDOWS:
        with storage._open(path, private=True) as stream:
            yield stream
        return
    # Legacy Linux installs used the owner's umask for files inside this
    # private directory. Read them through that directory, without changing
    # their mode or weakening the permissions on the new candidate.
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        folder = os.fstat(descriptor)
        require(folder.st_uid == os.getuid() and not folder.st_mode & 0o077,
                "The installed runtime directory must be private to this owner.")
        with storage._open(path.name, dir_fd=descriptor) as stream:
            info = os.fstat(stream.fileno())
            require(info.st_uid == os.getuid() and info.st_nlink == 1,
                    "Installed runtime files must belong to this owner and be singly linked.")
            yield stream
    finally:
        os.close(descriptor)


def _installed_helpers(root):
    result = {}
    for name in jobs.HELPERS:
        with _read_runtime_file(root / name) as stream:
            raw = stream.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "An installed helper exceeds the supported size.")
        result[name] = sha256(raw).hexdigest()
    return result


def _binding(catalog):
    storage._directory(jobs.ROOT, private=True)
    storage._directory(catalog.parent)
    if jobs.WINDOWS:
        # Older Windows profiles can grant a service account read access.
        # Protect the observed identity from edits without changing that ACL.
        from desktop_install import InstallerWindowsSecurity

        permissions = InstallerWindowsSecurity()
        permissions.verify_parent(catalog.parent)
        permissions.verify_parent(catalog)
    maximum = node_registry.MAX_SERVICE_DOCUMENT_BYTES
    with storage._open(catalog, private=not jobs.WINDOWS) as stream:
        catalog_bytes = stream.read(maximum + 1)
    require(len(catalog_bytes) <= maximum, "The existing Core catalog is too large.")
    document = json.loads(catalog_bytes.decode("utf-8-sig"))
    # This is the existing desktop/MCP catalog. Its valid legacy routes
    # remain in place during the read-only rehearsal.
    local = nodes.validate(document).local_id
    legacy = [entry["id"] for entry in document["nodes"] if "legacy_route" in entry]
    with _read_runtime_file(jobs.DATABASE) as stream:
        database = os.fstat(stream.fileno())
    return {"node_id": local, "catalog_sha256": sha256(catalog_bytes).hexdigest(), "legacy_route_nodes": legacy,
            "database_identity": {"dev": str(database.st_dev), "ino": str(database.st_ino)}}


def prepare(source, pin, catalog, directory):
    manifest = linux_install.release_manifest(source, pin)
    catalog = local_setup._target(catalog)
    binding = _binding(catalog)
    current = _installed_helpers(jobs.ROOT)
    directory = local_setup._target(directory)
    release = directory / ("release-" + pin)
    require(not directory.is_relative_to(jobs.ROOT)
            and (source == release or not source.is_relative_to(directory)),
            "Use separate locations for the installed worker, source, and verified candidate.")
    storage._directory(directory, create=True, private=True)
    linux_install.copy_release(source, release, manifest, pin, directory)
    state = _rehearse(jobs.DATABASE, directory)
    require(_binding(catalog) == binding and _installed_helpers(jobs.ROOT) == current,
            "The installed files or catalog changed during rehearsal.")
    changed = [name for name, old in current.items() if old != manifest["files"]["agent/" + name]["sha256"]]
    return {"status": "staged", "source_commit": manifest["source_commit"], "artifact_sha256": pin,
            "staged_release": str(release), **binding, "installed_helpers": current,
            "changed_helpers": changed, "rehearsal": state, "activated": False}


def main(argv=None):
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument("--manifest-sha256", required=True)
    command.add_argument("--catalog", type=Path)
    args = command.parse_args(argv)
    try:
        catalog = args.catalog or nodes.registry_path(desktop=True)
        directory = jobs.ROOT.parent / "Vincula-Candidates/core-upgrades"
        source = Path(__file__).resolve().parents[1]
        result = prepare(source, args.manifest_sha256, catalog, directory)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
