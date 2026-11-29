# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Destination-owner access plans for an already installed Core runtime.

The runtime is a trusted Python dependency, never a wire request or a HOME
override. No initialization, worker, SSH, controller-profile or Desktop action
occurs here. SQLite mode=ro is logically read-only; WAL can use its normal SHM
bookkeeping. The explicit owner-controlled paths must remain quiescent during
apply: filesystem observations are not a multi-file transaction or an OS fence.
"""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from uuid import UUID

import node_registry

FORMAT = "vincula-node-access"
VERSION = 1
MAX_PLAN_BYTES = 256 * 1024
ALIAS = re.compile(r"[a-z][a-z0-9_-]{0,47}")
DIGEST = re.compile(r"[0-9a-f]{64}")
POLICIES = ("large_file", "copy_metadata", "endpoint_binding")


class AccessConflict(ValueError):
    """The reviewed owner-local preimage no longer matches."""


class AccessPrecondition(ValueError):
    """First-enable prerequisites are missing; no work is stopped or repaired."""


def _require(condition, message):
    if not condition:
        raise AccessPrecondition(message)


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def _digest(value):
    return sha256(_canonical(value).encode("ascii")).hexdigest()


def _uuid(value):
    _require(type(value) is str and str(UUID(value)) == value, "Use a canonical node or operation UUID.")
    return value


def _literal(value):
    _require(isinstance(value, (str, Path)), "Use an explicit local absolute path.")
    text = str(value)
    _require(text and not any(ord(c) < 32 or ord(c) == 127 for c in text) and "~" not in Path(text).parts,
             "Use a literal local path without control characters or home expansion.")
    path = Path(text)
    _require(path.is_absolute() and ".." not in path.parts and path.resolve(strict=True) == path,
             "Use an existing canonical absolute path, without links or aliases.")
    return path


def _identity(info):
    # Native Windows volume/file identifiers can exceed both JavaScript's
    # exact integer range and 64 bits. A reviewed JSON plan must retain them
    # through any client without rounding before SHA/CAS validation.
    return {"dev": str(info.st_dev), "ino": str(info.st_ino)}


def _protected(runtime, path, *, directory=False):
    info = path.lstat()
    _require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
             "Links and reparse points are excluded from owner access configuration.")
    _require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             "Use an original directory or a singly linked regular file.")
    protection = {"mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid}
    if runtime.WINDOWS:
        # Existing Core checks: current account, SYSTEM and Administrators only;
        # inspect existing objects, never call any ACL writer.
        runtime.private_existing(path, directory=directory)
        import win32security as security
        descriptor = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, 0x17)
        protection["sddl"] = security.ConvertSecurityDescriptorToStringSecurityDescriptor(descriptor, 1, 0x17)
    else:
        _require(info.st_uid == os.getuid() and not info.st_mode & 0o022,
                 "Owner configuration must be owned by this account and not writable by others.")
        # Include the actual ACL and other extended attributes, not just mode.
        attributes = {name: os.getxattr(path, name).hex() for name in os.listxattr(path)}
        _require("system.posix_acl_access" not in attributes and "system.posix_acl_default" not in attributes,
                 "Use owner configuration without an additional POSIX ACL.")
        protection["xattrs"] = attributes
    after = path.lstat()
    _require((info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_ctime_ns)
             == (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid, after.st_ctime_ns),
             "Owner configuration protection changed during inspection.")
    return {**_identity(after), "protection": protection}


def _ancestors(runtime, path):
    if runtime.WINDOWS:
        # The immediate application directory is private; standard Windows
        # ancestors can legitimately grant read access to other OS principals.
        return _protected(runtime, path.parent, directory=True)
    for parent in path.parents:
        info = parent.lstat()
        _require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()), "Unsafe configuration ancestor.")
        # OS-owned sticky temporary directories allow isolated owner fixtures,
        # without granting another account the right to replace their children.
        _require(not info.st_mode & 0o022 or info.st_uid == 0 and info.st_mode & stat.S_ISVTX,
                 "Configuration ancestors must not be writable by another account.")
    return _protected(runtime, path.parent, directory=True)


def _paths(runtime, catalog_path, node_id):
    _require(runtime.WINDOWS == (sys.platform == "win32"), "The runtime must use the actual local OS family.")
    root, database, catalog = _literal(runtime.ROOT), _literal(runtime.DATABASE), _literal(catalog_path)
    _require(database == root / "jobs.sqlite3", "The database must be the existing runtime's jobs.sqlite3.")
    root_info = _protected(runtime, root, directory=True)
    _ancestors(runtime, root)
    database_info = _protected(runtime, database)
    _ancestors(runtime, catalog)
    catalog_info = _protected(runtime, catalog)
    with catalog.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(node_registry.MAX_SERVICE_DOCUMENT_BYTES + 1)
        _require(_identity(opened) == {name: catalog_info[name] for name in ("dev", "ino")}, "Catalog identity changed.")
    _require(len(raw) <= node_registry.MAX_SERVICE_DOCUMENT_BYTES, "Core catalog exceeds one MiB.")
    _require(_protected(runtime, catalog) == catalog_info, "Catalog protection changed.")
    family = "windows" if runtime.WINDOWS else "linux"
    registry = node_registry.from_service_document(json.loads(raw.decode("utf-8-sig")), family,
                                                   "NUL" if runtime.WINDOWS else "/dev/null")
    _require(registry.local_id == _uuid(node_id), "The explicit Core catalog belongs to another destination UUID.")
    return {"root": {"path": str(root), "object": root_info},
            "database": {"path": str(database), "object": database_info},
            "catalog": {"path": str(catalog), "object": catalog_info, "sha256": sha256(raw).hexdigest()}}


def _roots(runtime, values):
    _require(type(values) is list and len(values) <= 32, "Supply up to 32 explicit authorized roots.")
    checked, aliases = [], set()
    for value in values:
        _require(type(value) is dict and set(value) == {"alias", "path", "writable"}, "Use exact authorized-root fields.")
        alias = value["alias"]
        _require(type(alias) is str and ALIAS.fullmatch(alias) and alias not in aliases, "Use distinct supported root aliases.")
        _require(type(value["writable"]) is bool, "Root write permission must be an explicit boolean.")
        path = _literal(value["path"])
        info = runtime.files.regular_info(path)
        _require(stat.S_ISDIR(info.st_mode), "An authorized root must be an existing local directory.")
        checked.append({"alias": alias, "path": str(path), "writable": value["writable"],
                        "identity": _identity(info)})
        aliases.add(alias)
    return checked


@contextmanager
def _database(path, *, write):
    with closing(sqlite3.connect(Path(path).as_uri() + ("?mode=rw" if write else "?mode=ro"), uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        if not write:
            db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield db
            if write:
                db.commit()
        finally:
            if db.in_transaction:
                db.rollback()


def _policies(runtime):
    return {"large_file": runtime.transfer_state, "copy_metadata": runtime.large_copy_state,
            "endpoint_binding": runtime.copy_endpoint_bindings}


def _before(runtime, db):
    modes = db.execute("SELECT mode FROM policy").fetchall()
    native = db.execute("SELECT id,enabled FROM direct_execution_policy").fetchall()
    _require(len(modes) == 1 and modes[0][0] in {"ask", "full"} and len(native) == 1
             and native[0][0] == 1 and native[0][1] in (0, 1), "Initialize valid owner policies before access setup.")
    value = {"profile": modes[0][0], "native_enabled": bool(native[0][1]),
             **{name: module.policy(db) for name, module in _policies(runtime).items()},
             "copy_io": runtime.copy_io_state.policy(db), "resources": runtime.resource_policy.policy(db),
             "grants": [dict(row) for row in db.execute("SELECT alias,directory,writable FROM file_roots ORDER BY alias")]}
    return value, {name: _digest(document) for name, document in value.items()}


def _idle(db):
    checks = {
        "active_file_endpoint": "SELECT 1 FROM large_file_endpoints WHERE phase NOT IN ('denied','revoked','cleaned','published') LIMIT 1",
        "held_file_claim": "SELECT 1 FROM large_file_claims WHERE released IS NULL LIMIT 1",
        "unconfirmed_file_cleanup": "SELECT 1 FROM large_file_attempts WHERE cleanup_confirmed=0 LIMIT 1",
        "unfinished_copy_enrollment": "SELECT 1 FROM large_copy_controllers WHERE phase!='stopped' OR cleanup_epoch IS NULL OR cleanup_epoch!=epoch OR runtime_run_id IS NOT NULL LIMIT 1",
        "pending_binding_intent": "SELECT 1 FROM copy_binding_intents WHERE decision IS NULL AND bound_revision IS NULL LIMIT 1",
        "active_endpoint_binding": "SELECT 1 FROM copy_endpoint_bindings WHERE phase='active' LIMIT 1",
        "unreconciled_copy_io": "SELECT 1 FROM copy_io_runs WHERE reconciled=0 LIMIT 1",
        "held_copy_io_claim": "SELECT 1 FROM copy_io_claims WHERE released IS NULL LIMIT 1",
    }
    for reason, query in checks.items():
        if db.execute(query).fetchone() is not None:
            raise AccessPrecondition("First-enable access setup refused: " + reason)


def _effects(db, before, requested):
    saved = {row["alias"]: row for row in before["grants"]}
    additions = []
    for root in requested["authorized_roots"]:
        previous = saved.get(root["alias"])
        expected = {"alias": root["alias"], "directory": root["path"], "writable": int(root["writable"])}
        _require(previous is None or previous == expected, "An existing grant cannot be overwritten by access setup.")
        if previous is None:
            _require(db.execute("SELECT 1 FROM file_requests WHERE root=? AND (operation!='import' OR state!='completed') LIMIT 1",
                                (root["alias"],)).fetchone() is None, "A new grant would invalidate existing file requests.")
            additions.append(root["alias"])
    effects = {"new_grants": additions, "queued_to_pending": [], "native_approvals_cleared": [], "auto_files_to_pending": []}
    if requested["profile"] == "ask" and before["profile"] != "ask":
        effects["queued_to_pending"] = [row[0] for row in db.execute("SELECT id FROM jobs WHERE state='queued' ORDER BY id")]
        effects["native_approvals_cleared"] = [dict(row) for row in db.execute(
            "SELECT d.id,d.approved_sha256,d.approval_mode FROM direct_process_jobs d JOIN jobs j ON j.id=d.id "
            "WHERE j.state IN ('pending','queued') AND (d.approved_sha256 IS NOT NULL OR d.approval_mode IS NOT NULL) ORDER BY d.id")]
        effects["auto_files_to_pending"] = [row[0] for row in db.execute("SELECT id FROM file_requests WHERE state='approved' AND auto=1 ORDER BY id")]
    return effects


def _remaining():
    return [{"code": "controller_profile_not_written", "reason": "An owner-local Core catalog profile file is a separate step."},
            {"code": "autonomous_io_not_enabled", "reason": "No copy I/O authority opt-in is applied; Linux-only controller qualification remains separate."},
            {"code": "worker_not_attested", "reason": "Policy configuration does not prove a live worker or a completed authorized job."},
            {"code": "desktop_not_configured", "reason": "Mouse, keyboard and clipboard require the optional interactive Desktop setup."},
            {"code": "os_rights_unchanged", "reason": "The selected profile cannot grant additional operating-system privileges."}]


def plan(runtime, *, operation_id, catalog_path, node_id, profile, authorized_roots,
         file_access, copy_metadata, endpoint_binding):
    """Review exact owner-local changes; file_access selects protocol-2 files.

    Legacy file access is controlled separately by the explicit root grants.
    Neither Ask nor Full grants additional operating-system privileges.
    """
    _uuid(operation_id)
    _require(type(profile) is str and profile in {"ask", "full"}, "Choose Ask or Full explicitly.")
    flags = {"large_file": file_access, "copy_metadata": copy_metadata, "endpoint_binding": endpoint_binding}
    _require(all(type(value) is bool for value in flags.values()), "Each supported file/copy opt-in must be explicit.")
    paths = _paths(runtime, catalog_path, node_id)
    requested = {"profile": profile, "native_enabled": True, "authorized_roots": _roots(runtime, authorized_roots), **flags}
    with _database(paths["database"]["path"], write=False) as db:
        before, revisions = _before(runtime, db)
        _require(not before["copy_io"]["enabled"], "Autonomous I/O is outside first-enable access setup.")
        _idle(db)
        effects = _effects(db, before, requested)
        state_id = runtime.resource_policy.state_id(db)
    _require(_paths(runtime, catalog_path, node_id) == paths, "Owner configuration paths changed during planning.")
    body = {"format": FORMAT, "version": VERSION, "operation_id": operation_id, "node_id": node_id,
            **paths, "state_id": state_id, "before": before, "revisions": revisions,
            "requested": requested, "effects": effects, "remaining_steps": _remaining()}
    _require(len(_canonical(body).encode("ascii")) <= MAX_PLAN_BYTES, "The access plan exceeds its bound.")
    return {"ok": True, "state": "planned", "ready": False, "plan": body, "plan_sha256": _digest(body)}


def _apply_policy_changes(runtime, db, before, requested, new_grants):
    """Run the reviewed setters inside the caller's existing transaction."""
    runtime.set_mode(db, requested["profile"])
    runtime.direct_execution.set_enabled(db, True)
    for root in requested["authorized_roots"]:
        if root["alias"] in new_grants:
            runtime.files.grant(db, root["alias"], root["path"], root["writable"])
    for name, module in _policies(runtime).items():
        if before[name]["enabled"] != requested[name]:
            module.set_policy(db, {**before[name], "enabled": requested[name]}, module.digest(before[name]))


def apply(runtime, *, plan, expected_plan_sha256):
    """Apply exactly the reviewed preimage in one DB transaction, with no retry."""
    _require(type(plan) is dict and type(expected_plan_sha256) is str and DIGEST.fullmatch(expected_plan_sha256),
             "Supply the reviewed owner access plan and SHA256.")
    raw = _canonical(plan)
    if len(raw.encode("ascii")) > MAX_PLAN_BYTES or sha256(raw.encode("ascii")).hexdigest() != expected_plan_sha256:
        raise AccessConflict("The reviewed access plan changed.")
    body = json.loads(raw)
    _require(body.get("format") == FORMAT and type(body.get("version")) is int and body["version"] == VERSION,
             "Unsupported owner access plan.")
    request = body["requested"]
    roots = [{key: root[key] for key in ("alias", "path", "writable")} for root in request["authorized_roots"]]
    # Rebuild the entire public schema rather than trust caller-added fields or
    # a caller's claim about platform support, effects or policy revisions.
    fresh = globals()["plan"](runtime, operation_id=body["operation_id"], catalog_path=body["catalog"]["path"],
        node_id=body["node_id"], profile=request["profile"], authorized_roots=roots,
        file_access=request["large_file"], copy_metadata=request["copy_metadata"], endpoint_binding=request["endpoint_binding"])
    if fresh["plan"] != body:
        raise AccessConflict("Owner paths, policies, grants or declared effects changed; review a fresh plan.")
    with _database(body["database"]["path"], write=True) as db:
        before, revisions = _before(runtime, db)
        _idle(db)
        if (runtime.resource_policy.state_id(db) != body["state_id"] or before != body["before"]
                or revisions != body["revisions"] or _effects(db, before, request) != body["effects"]):
            raise AccessConflict("Owner policy or declared side effects changed before the transaction.")
        if _paths(runtime, body["catalog"]["path"], body["node_id"]) != {name: body[name] for name in ("root", "database", "catalog")}:
            raise AccessConflict("Owner path identity changed before apply.")
        if _roots(runtime, roots) != request["authorized_roots"]:
            raise AccessConflict("An authorized directory changed before apply.")
        _apply_policy_changes(runtime, db, before, request, body["effects"]["new_grants"])
        if _roots(runtime, roots) != request["authorized_roots"]:
            raise AccessConflict("An authorized directory changed during apply; DB changes were rolled back.")
        if _paths(runtime, body["catalog"]["path"], body["node_id"]) != {name: body[name] for name in ("root", "database", "catalog")}:
            raise AccessConflict("Owner path identity changed during apply; DB changes were rolled back.")
        after, revisions = _before(runtime, db)
    return {"ok": True, "state": "applied", "ready": False, "operation_id": body["operation_id"],
            "node_id": body["node_id"], "plan_sha256": expected_plan_sha256,
            "owner_configuration_applied": True, "policies": after, "revisions": revisions,
            "effects": body["effects"], "remaining_steps": _remaining()}
