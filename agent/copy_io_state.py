# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Core copy I/O ledger; caller owns BEGIN IMMEDIATE and every OS/transport proof.

No process, filesystem, network, job or remote quota operations occur here.
Binding observations/cleanup/reconciliation are trusted LOCAL wrapper inputs,
never assertions accepted from wire clients. Same-account full agents are not
isolated by these cooperative fences. Recovery can requeue an unlaunched
reservation. A released local slot does not reconcile a launched run.
"""
from dataclasses import dataclass, field
from hashlib import sha256
import json
import math
import re
import time
from uuid import uuid4

import large_copy_state as metadata
import large_transfer_plans as plans
import resource_policy
import transfer_state as files

DEFAULT_POLICY = {"version": 1, "enabled": False, "max_active_controllers": 1}
SIDES = ("source", "destination")
MAX_JSON = 128 * 1024
CLAIM_FIELDS = {"kind", "run_id", "controller_id", "controller_epoch", "authority_state_id",
                "generation", "cleanup_nonce", "context_sha256"}
RESERVATION_HISTORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS copy_io_abandoned_reservations(
 run_id TEXT NOT NULL,generation TEXT NOT NULL,document TEXT NOT NULL,document_sha256 TEXT NOT NULL,
 PRIMARY KEY(run_id,generation));
"""
SCHEMA = """
CREATE TABLE IF NOT EXISTS copy_io_policy(id INTEGER PRIMARY KEY CHECK(id=1), document TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS copy_io_workers(generation TEXT PRIMARY KEY,state_id TEXT NOT NULL,capability TEXT NOT NULL,seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS copy_io_runs(
 run_id TEXT PRIMARY KEY,controller_id TEXT NOT NULL,definition TEXT NOT NULL,definition_sha256 TEXT NOT NULL,
 phase TEXT NOT NULL,stop_reason TEXT,created REAL NOT NULL,finished REAL,outcome TEXT,reconciled INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS copy_io_one_unreconciled ON copy_io_runs(controller_id) WHERE reconciled=0;
CREATE TABLE IF NOT EXISTS copy_io_claims(run_id TEXT PRIMARY KEY,document TEXT NOT NULL,acquired REAL NOT NULL,released REAL);
CREATE TABLE IF NOT EXISTS copy_io_launches(run_id TEXT PRIMARY KEY,intent_sha256 TEXT NOT NULL,launch_possible INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS copy_io_calls(run_id TEXT NOT NULL,sequence INTEGER NOT NULL,descriptor TEXT NOT NULL,
 descriptor_sha256 TEXT NOT NULL,phase TEXT NOT NULL,created REAL NOT NULL,PRIMARY KEY(run_id,sequence));
CREATE TABLE IF NOT EXISTS copy_io_results(run_id TEXT NOT NULL,sequence INTEGER NOT NULL,ordinal INTEGER NOT NULL,
 document TEXT NOT NULL,document_sha256 TEXT NOT NULL,created REAL NOT NULL,PRIMARY KEY(run_id,sequence,ordinal));
CREATE TABLE IF NOT EXISTS copy_io_bindings(run_id TEXT NOT NULL,side TEXT NOT NULL,revision INTEGER NOT NULL,
 document TEXT NOT NULL,document_sha256 TEXT NOT NULL,observed REAL NOT NULL,PRIMARY KEY(run_id,side,revision));
CREATE TABLE IF NOT EXISTS copy_io_content(run_id TEXT PRIMARY KEY,header TEXT NOT NULL,header_sha256 TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS copy_io_cleanup(run_id TEXT PRIMARY KEY,document TEXT NOT NULL,document_sha256 TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS copy_io_reconciliations(run_id TEXT PRIMARY KEY,document TEXT NOT NULL,document_sha256 TEXT NOT NULL);
""" + RESERVATION_HISTORY_SCHEMA


@dataclass
class CopyCheckpoint:
    sequence: int = 0
    calls_sha256: str = ""
    checked: dict = field(default_factory=dict)
    written: dict = field(default_factory=dict)
    commit_job_id: str | None = None
    cleaned: dict = field(default_factory=dict)
    pending_commit: dict | None = None
    pending_block: dict | None = None
    pending_cleanup: tuple[dict, dict] | None = None

    def seal(self):
        data = {"sequence": self.sequence, "calls_sha256": self.calls_sha256}
        if self.commit_job_id is not None:
            data["commit_job_id"] = self.commit_job_id
        if self.pending_commit is not None:
            data["pending_commit"] = True
        if self.pending_block is not None:
            data["pending_block"] = True
        if self.pending_cleanup is not None:
            data["pending_cleanup"] = True
        return data


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value):
    return sha256(canonical(value).encode("ascii")).hexdigest()


def _json(value, maximum=MAX_JSON):
    raw = canonical(value)
    if len(raw) > maximum:
        raise ValueError("Copy I/O metadata exceeds its bound.")
    return json.loads(raw)


def _fields(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError("Use the exact copy I/O fields.")


def _integer(value, minimum=0, maximum=2**63 - 1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Use a bounded exact integer.")
    return value


def _sha(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("Use a lowercase SHA-256 digest.")
    return value


def _uuid(value):
    return plans.identity(value)


def _clock(now=None):
    value = time.time() if now is None else now
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("Use a finite nonnegative clock.")
    return value


def _tx(db):
    if not db.in_transaction:
        raise ValueError("Use the caller's BEGIN IMMEDIATE transaction.")


def _settings(value):
    _fields(value, DEFAULT_POLICY)
    if type(value["version"]) is not int or value["version"] != 1 or type(value["enabled"]) is not bool:
        raise ValueError("Invalid copy I/O policy.")
    return dict(version=1, enabled=value["enabled"], max_active_controllers=_integer(value["max_active_controllers"], 1, 4))


def policy(db):
    _tx(db)
    row = db.execute("SELECT document FROM copy_io_policy WHERE id=1").fetchone()
    return _settings(json.loads(row[0]) if row else DEFAULT_POLICY)


def set_policy(db, document, expected_revision=None):
    before = policy(db)
    if expected_revision is not None and _sha(expected_revision) != digest(before):
        raise ValueError("Copy I/O policy CAS differs.")
    checked = _settings(document)
    db.execute("INSERT OR REPLACE INTO copy_io_policy VALUES(1,?)", (canonical(checked),))
    return {"policy": checked, "revision": digest(checked)}


def worker_seen(db, generation, capability, *, expected_state_id, now=None):
    _tx(db)
    now = _clock(now)
    _fields(capability, {"version", "helpers_sha256"})
    if type(capability["version"]) is not int or capability["version"] != 1:
        raise ValueError("Unsupported copy I/O worker capability.")
    _sha(capability["helpers_sha256"])
    snapshot = resource_policy.status(db, now)
    worker = snapshot["worker"]
    if (_uuid(expected_state_id) != snapshot["state_id"] or worker is None
            or worker["generation"] != _uuid(generation) or not worker["fresh"]):
        raise ValueError("Attest only the current fresh resource worker and actual history.")
    previous = db.execute("SELECT state_id,capability FROM copy_io_workers WHERE generation=?", (generation,)).fetchone()
    if previous and (previous[0] != expected_state_id or previous[1] != canonical(capability)):
        raise ValueError("A worker generation cannot change its capability or history.")
    db.execute("INSERT INTO copy_io_workers VALUES(?,?,?,?) ON CONFLICT(generation) DO UPDATE SET seen=excluded.seen",
               (generation, expected_state_id, canonical(capability), now))
    return worker_info(db, now)


def worker_info(db, now=None):
    _tx(db)
    now = _clock(now)
    snapshot = resource_policy.status(db, now)
    worker = snapshot["worker"]
    record = db.execute("SELECT state_id,capability,seen FROM copy_io_workers WHERE generation=?",
                        (worker["generation"],)).fetchone() if worker else None
    remaining = 0.0
    capability = json.loads(record[1]) if record else None
    if (worker and worker["fresh"] and record and record[0] == snapshot["state_id"]
            and 0 <= now - record[2] < resource_policy.FRESH_SECONDS):
        remaining = min(worker["fresh_remaining_seconds"], resource_policy.FRESH_SECONDS - (now - record[2]))
    return {"generation": worker["generation"] if worker else None, "state_id": snapshot["state_id"],
            "fresh": remaining > 0, "fresh_remaining_seconds": remaining, "capability": capability}


def _row(db, run_id):
    _tx(db)
    row = db.execute("SELECT controller_id,definition,definition_sha256,phase,stop_reason,finished,outcome,reconciled "
                     "FROM copy_io_runs WHERE run_id=?", (_uuid(run_id),)).fetchone()
    if row is None:
        raise ValueError("Unknown copy I/O run.")
    value = dict(zip(("controller_id", "definition", "definition_sha256", "phase", "stop_reason", "finished", "outcome", "reconciled"), tuple(row)))
    value["definition"] = json.loads(value["definition"])
    if digest(value["definition"]) != value["definition_sha256"] or value["definition"]["controller_id"] != value["controller_id"]:
        raise ValueError("Copy I/O immutable run digest differs.")
    value["run_id"] = run_id
    return value


def details(db, run_id):
    """Private local wrapper details; not a public RPC response."""
    return _json(_row(db, run_id))


def status(db, run_id):
    row = _row(db, run_id)
    claim = db.execute("SELECT released FROM copy_io_claims WHERE run_id=?", (run_id,)).fetchone()
    launch = db.execute("SELECT launch_possible FROM copy_io_launches WHERE run_id=?", (run_id,)).fetchone()
    pending = db.execute("SELECT COUNT(*) FROM copy_io_calls WHERE run_id=? AND phase='possibly_sent'", (run_id,)).fetchone()[0]
    return {"version": 1, "run_id": run_id, "controller_id": row["controller_id"], "purpose": row["definition"]["purpose"],
            "controller_epoch": row["definition"]["controller_epoch"], "authority_state_id": row["definition"]["authority_state_id"],
            "context_sha256": digest(row["definition"]["runtime_context"]), "phase": row["phase"],
            "stop_reason": row["stop_reason"], "local_slot_held": claim is not None and claim[0] is None,
            "launch_possible": bool(launch and launch[0]), "unresolved_calls": pending,
            "local_finished": row["finished"] is not None, "outcome": row["outcome"], "reconciled": bool(row["reconciled"])}


def info(db, now=None):
    settings = policy(db)
    return {"version": 1, "policy": settings, "revision": digest(settings), "worker": worker_info(db, now),
            "held_slots": db.execute("SELECT COUNT(*) FROM copy_io_claims WHERE released IS NULL").fetchone()[0]}


def _preview(row, side, preview):
    _fields(preview, {"version", "manifest", "proposal", "local_node_id", "request_sha256", "expected_binding_revision"})
    expected = metadata._proposal(row, side)
    if (type(preview["version"]) is not int or preview["version"] != 1 or canonical(preview["manifest"]) != canonical(row["definition"]["manifest"])
            or canonical(preview["proposal"]) != canonical(expected) or preview["local_node_id"] != row["definition"]["manifest"]["request"][side]["node_id"]):
        raise ValueError("Binding preview differs from the original proposal.")
    _sha(preview["request_sha256"])
    _integer(preview["expected_binding_revision"])
    return _json(preview)


def _binding(row, side, value, expected_revision):
    if value is None:
        return None
    _fields(value, {"revision", "token", "intent_sha256", "preview"})
    preview = _preview(row, side, value["preview"])
    if (_integer(value["revision"], 1) != expected_revision + 1 or preview["expected_binding_revision"] != expected_revision
            or value["intent_sha256"] != digest(preview) or value["token"] != metadata._proposal(row, side)["proposal_sha256"]):
        raise ValueError("Capture the exact active r-to-r+1 binding.")
    return _json(value)


def _context(row, value):
    _fields(value, {"version", "profile_sha256", "catalog_sha256", "provider_sha256", "helpers_sha256", "endpoints"})
    if type(value["version"]) is not int or value["version"] != 1:
        raise ValueError("Unsupported copy I/O context.")
    for name in ("profile_sha256", "catalog_sha256", "provider_sha256", "helpers_sha256"):
        _sha(value[name])
    _fields(value["endpoints"], SIDES)
    manifest = row["definition"]["manifest"]
    for side in SIDES:
        endpoint = value["endpoints"][side]
        _fields(endpoint, {"node_id", "endpoint_id", "state_id", "epoch", "proposal_sha256", "expected_binding_revision", "binding"})
        proposal = metadata._proposal(row, side)
        if (endpoint["node_id"] != manifest["request"][side]["node_id"] or endpoint["endpoint_id"] != proposal["endpoint_id"]
                or endpoint["state_id"] != proposal["endpoint_state_id"] or endpoint["epoch"] != proposal["expected_endpoint_epoch"]
                or endpoint["proposal_sha256"] != proposal["proposal_sha256"]):
            raise ValueError("Endpoint context differs from the immutable manifest/intent.")
        _integer(endpoint["epoch"], 1)
        _integer(endpoint["expected_binding_revision"])
        _binding(row, side, endpoint["binding"], endpoint["expected_binding_revision"])
    return _json(value)


def _scope(db, row):
    definition = row["definition"]
    controller = metadata._row(db, row["controller_id"])
    if (definition["authority_state_id"] != resource_policy.state_id(db)
            or controller["definition"]["authority_state_id"] != definition["authority_state_id"]
            or controller["definition"]["manifest_sha256"] != definition["manifest_sha256"]
            or controller["intent_sha256"] != definition["intent_sha256"]):
        raise ValueError("Copy I/O authority history, manifest or exact intent changed.")
    epoch = definition["controller_epoch"]
    if not (controller["epoch"] == epoch or controller["phase"] in {"stopping", "stopped"} and controller["stopped_from_epoch"] == epoch):
        raise ValueError("A successor controller is outside this run's scope.")
    return controller


def _data(db, row, now, generation=None, *, endpoint_permission=True, claiming=False):
    if type(endpoint_permission) is not bool:
        raise ValueError("Use an explicit trusted local endpoint-permission mode.")
    controller = _scope(db, row)
    definition, context = row["definition"], row["definition"]["runtime_context"]
    if (row["phase"] not in {"queued", "claimed", "running"} or controller["phase"] != "enrolling"
            or controller["epoch"] != definition["controller_epoch"] or not policy(db)["enabled"]
            or not metadata.policy(db)["enabled"] or not metadata._approved(controller, metadata._mode(db))
            or now >= controller["definition"]["manifest"]["plan"]["expires_at"]):
        raise ValueError("Copy I/O data policy, consent, epoch or lifetime is unavailable.")
    worker = worker_info(db, now)
    if (not worker["fresh"] or worker["capability"]["helpers_sha256"] != context["helpers_sha256"]
            or generation is not None and worker["generation"] != generation):
        raise ValueError("The original feature-aware worker is unavailable.")
    owner = controller["worker_generation"]
    enrollment_generation = worker["generation"]
    if claiming and owner not in {None, enrollment_generation} and _recovered_reservation(db, row, owner):
        enrollment_generation = owner
    if owner not in {None, enrollment_generation}:
        raise ValueError("The original feature-aware worker is unavailable.")
    if definition["purpose"] == "copy":
        if owner != enrollment_generation:
            raise ValueError("Copy cannot replace the sticky enrollment generation.")
        if controller["runtime_run_id"] not in {None, row["run_id"]}:
            raise ValueError("Another runtime owns the metadata controller.")
        for side in SIDES:
            saved = db.execute("SELECT phase,proposal,receipt FROM large_copy_outbox WHERE controller_id=? AND epoch=? AND side=?",
                               (row["controller_id"], definition["controller_epoch"], side)).fetchone()
            proposal = metadata._proposal(controller, side)
            expected = {"version": 1, "side": side, "endpoint_id": proposal["endpoint_id"], "endpoint_state_id": proposal["endpoint_state_id"],
                        "endpoint_epoch": proposal["expected_endpoint_epoch"], "binding": proposal["binding"], "proposal_sha256": proposal["proposal_sha256"], "bound": True}
            if not saved or saved[0] != "confirmed" or canonical(json.loads(saved[1])) != canonical(proposal) or canonical(json.loads(saved[2] or "null")) != canonical(expected):
                raise ValueError("Copy needs both exact authenticated binding ACKs.")
            if context["endpoints"][side]["binding"] is None:
                raise ValueError("Copy needs both captured active bindings.")
    elif controller["runtime_run_id"] is not None:
        raise ValueError("Enrollment cannot replace a runtime link.")
    # Polling may wait for an endpoint's exact content consent. It checks all
    # controller/worker gates above but does not authorize any endpoint effect.
    if not endpoint_permission:
        return controller, worker
    # Remote endpoints perform their own authoritative grant checks. For a
    # co-located endpoint, repeat its current SQL authorization here as well.
    for side in SIDES:
        endpoint = context["endpoints"][side]
        if endpoint["node_id"] == controller["definition"]["local_node_id"]:
            record = files.details(db, endpoint["endpoint_id"])
            grant = db.execute("SELECT directory,writable FROM file_roots WHERE alias=?",
                               (record["spec"][side]["root"],)).fetchone()
            current = {"directory": grant[0], "writable": bool(grant[1])} if grant else None
            files.guard(db, endpoint["endpoint_id"], endpoint["epoch"], grant=current, now=now, require_reserved=False)
            if current is None:
                raise ValueError("The current local folder grant was revoked.")
    return controller, worker


def enqueue_run(db, run_id, controller_id, purpose, *, expected_controller_epoch, expected_authority_state_id,
                expected_intent_sha256, runtime_context, now=None):
    _tx(db)
    now, run_id = _clock(now), _uuid(run_id)
    if purpose not in {"enrollment", "copy"}:
        raise ValueError("Unsupported immutable I/O purpose.")
    controller = metadata._bound(db, controller_id, expected_authority_state_id, expected_controller_epoch)
    if _sha(expected_intent_sha256) != controller["intent_sha256"]:
        raise ValueError("The exact controller intent changed.")
    context = _context(controller, runtime_context)
    definition = {"controller_id": controller_id, "purpose": purpose, "controller_epoch": expected_controller_epoch,
                  "authority_state_id": expected_authority_state_id, "intent_sha256": expected_intent_sha256,
                  "manifest_sha256": controller["definition"]["manifest_sha256"], "runtime_context": context}
    existing = db.execute("SELECT definition_sha256 FROM copy_io_runs WHERE run_id=?", (run_id,)).fetchone()
    if existing:
        if existing[0] != digest(definition):
            raise ValueError("A run UUID cannot bind another immutable attempt.")
        return status(db, run_id)
    temporary = {"run_id": run_id, "controller_id": controller_id, "definition": definition, "phase": "queued"}
    _data(db, temporary, now)
    if db.execute("SELECT 1 FROM copy_io_runs WHERE controller_id=? AND reconciled=0", (controller_id,)).fetchone():
        raise ValueError("An unreconciled run still owns this controller.")
    db.execute("INSERT INTO copy_io_runs(run_id,controller_id,definition,definition_sha256,phase,created) VALUES(?,?,?,?, 'queued',?)",
               (run_id, controller_id, canonical(definition), digest(definition), now))
    if purpose == "copy":
        db.execute("UPDATE large_copy_controllers SET runtime_run_id=? WHERE id=? AND runtime_run_id IS NULL", (run_id, controller_id))
    return status(db, run_id)


def claim_document(value):
    _fields(value, CLAIM_FIELDS)
    if value["kind"] != "copy-io":
        raise ValueError("Unknown local claim namespace.")
    for name in ("run_id", "controller_id", "authority_state_id", "generation", "cleanup_nonce"):
        _uuid(value[name])
    _integer(value["controller_epoch"], 1)
    _sha(value["context_sha256"])
    return _json(value)


def launch_ticket(claim):
    claim = claim_document(claim)
    return {"claim": claim, "intent_sha256": digest({"version": 1, "kind": "copy-io-launch", "claim": claim})}


def _retired_reservation(row, generation, raw, pin):
    document = json.loads(raw)
    fields = {"version", "ticket", "acquired", "recovered_by_generation", "recovered_at"}
    version = document.get("version") if isinstance(document, dict) else None
    if type(version) is not int or version not in {1, 2}:
        raise ValueError("Unsupported retired reservation version.")
    _fields(document, fields | ({"checkpoint", "cleanup"} if version == 2 else set()))
    ticket, definition = document["ticket"], row["definition"]
    _fields(ticket, {"claim", "intent_sha256"})
    claim = ticket["claim"]
    if (digest(document) != pin or canonical(launch_ticket(claim)) != canonical(ticket)
            or claim["run_id"] != row["run_id"] or claim["controller_id"] != row["controller_id"]
            or claim["generation"] != generation or claim["controller_epoch"] != definition["controller_epoch"]
            or claim["authority_state_id"] != definition["authority_state_id"]
            or claim["context_sha256"] != digest(definition["runtime_context"])):
        raise ValueError("The retired reservation no longer matches the original run.")
    if version == 2:
        snapshot = document["checkpoint"]
        keys = {"sequence", "calls_sha256"}
        if isinstance(snapshot, dict):
            keys.update(set(snapshot) & {"commit_job_id", "pending_commit", "pending_block", "pending_cleanup"})
        _fields(snapshot, keys)
        _integer(snapshot["sequence"])
        _sha(snapshot["calls_sha256"])
        if "commit_job_id" in snapshot:
            _uuid(snapshot["commit_job_id"])
        if "pending_commit" in snapshot and (snapshot["pending_commit"] is not True or "commit_job_id" not in snapshot):
            raise ValueError("An uncertain commit checkpoint requires its derived identity.")
        if "pending_block" in snapshot and (snapshot["pending_block"] is not True or "commit_job_id" in snapshot):
            raise ValueError("An uncertain block checkpoint must precede the commit.")
        if "pending_cleanup" in snapshot and (snapshot["pending_cleanup"] is not True
                or "commit_job_id" not in snapshot or "pending_commit" in snapshot):
            raise ValueError("An uncertain cleanup must follow the original commit.")
        expected = dict(claim, kind="copy-io-cleanup", protocol_version=1,
                        intent_sha256=ticket["intent_sha256"], proof="guardian-tree-quiescent")
        if canonical(document["cleanup"]) != canonical(expected):
            raise ValueError("The checkpoint lacks the original guardian proof.")
    return document


def _recovered_reservation(db, row, generation):
    saved = db.execute("SELECT document,document_sha256 FROM copy_io_abandoned_reservations "
                       "WHERE run_id=? AND generation=?", (row["run_id"], generation)).fetchone()
    return _retired_reservation(row, generation, *saved) if saved is not None else None


def claim_io(db, run_id, generation, expected_context_sha256, now=None):
    row, now = _row(db, run_id), _clock(now)
    if row["phase"] != "queued" or row["finished"] is not None or row["reconciled"]:
        raise ValueError("Only a queued original run can claim I/O.")
    controller, worker = _data(db, row, now, _uuid(generation), claiming=True,
                               endpoint_permission=not _commit_recovery(db, row))
    context_sha = digest(row["definition"]["runtime_context"])
    if _sha(expected_context_sha256) != context_sha:
        raise ValueError("The private runtime context differs.")
    held = db.execute("SELECT COUNT(*) FROM copy_io_claims WHERE released IS NULL").fetchone()[0]
    if held >= policy(db)["max_active_controllers"]:
        raise ValueError("Copy I/O capacity is held.")
    claim = {"kind": "copy-io", "run_id": run_id, "controller_id": row["controller_id"],
             "controller_epoch": row["definition"]["controller_epoch"], "authority_state_id": row["definition"]["authority_state_id"],
             "generation": worker["generation"], "cleanup_nonce": str(uuid4()), "context_sha256": context_sha}
    ticket = launch_ticket(claim)
    db.execute("INSERT INTO copy_io_claims VALUES(?,?,?,NULL)", (run_id, canonical(claim), now))
    db.execute("INSERT INTO copy_io_launches VALUES(?,?,0)", (run_id, ticket["intent_sha256"]))
    db.execute("UPDATE copy_io_runs SET phase='claimed' WHERE run_id=?", (run_id,))
    if controller["worker_generation"] != generation:
        db.execute("UPDATE large_copy_controllers SET worker_generation=? WHERE id=?", (generation, row["controller_id"]))
    return claim


def _ticket(db, ticket, *, held=True):
    _tx(db)
    _fields(ticket, {"claim", "intent_sha256"})
    expected = launch_ticket(ticket["claim"])
    if canonical(expected) != canonical(ticket):
        raise ValueError("The immutable private launch ticket differs.")
    claim = expected["claim"]
    row = _row(db, claim["run_id"])
    saved = db.execute("SELECT document,released FROM copy_io_claims WHERE run_id=?", (claim["run_id"],)).fetchone()
    launch = db.execute("SELECT intent_sha256,launch_possible FROM copy_io_launches WHERE run_id=?", (claim["run_id"],)).fetchone()
    if (not saved or saved[0] != canonical(claim) or not launch or launch[0] != ticket["intent_sha256"]
            or held and saved[1] is not None):
        raise ValueError("This original I/O claim is absent or released.")
    definition = row["definition"]
    if (claim["controller_id"] != row["controller_id"] or claim["controller_epoch"] != definition["controller_epoch"]
            or claim["authority_state_id"] != definition["authority_state_id"] or claim["context_sha256"] != digest(definition["runtime_context"])):
        raise ValueError("Claim scope differs from the original run.")
    return row, bool(launch[1])


def recover_reservation(db, ticket, generation, now=None, *, cleanup=None):
    """Local only. The caller holds the successor's worker lock and the exact controller lock."""
    row, launched = _ticket(db, ticket, held=False)
    if launched != (cleanup is not None) or row["finished"] is not None:
        return False
    now, generation = _clock(now), _uuid(generation)
    claim, key = ticket["claim"], row["run_id"]
    stopping = row["phase"] == "stopping"
    if launched and (row["phase"] != "running" or row["definition"]["purpose"] != "copy"):
        return False
    worker = worker_info(db, now)
    controller = _scope(db, row)
    acquired = db.execute("SELECT acquired FROM copy_io_claims WHERE run_id=? AND released IS NULL", (key,)).fetchone()
    phase = "running" if launched else "claimed"
    if (generation == claim["generation"] or not worker["fresh"] or worker["generation"] != generation
            or acquired is None or controller["worker_generation"] != claim["generation"]
            or row["phase"] not in {phase, "stopping"} or row["reconciled"]):
        raise ValueError("Recovery requires the previous reservation and the current worker.")
    if any(db.execute(f"SELECT 1 FROM {table} WHERE run_id=? LIMIT 1", (key,)).fetchone()
           for table in ("copy_io_cleanup", "copy_io_reconciliations")):
        raise ValueError("A settled reservation cannot be requeued.")
    checkpoint = None
    if launched:
        expected = dict(claim, kind="copy-io-cleanup", protocol_version=1,
                        intent_sha256=ticket["intent_sha256"], proof="guardian-tree-quiescent")
        if canonical(cleanup) != canonical(expected):
            raise ValueError("Checkpoint recovery requires the original guardian cleanup.")
        checkpoint = _copy_checkpoint(db, row).seal()
    elif db.execute("SELECT 1 FROM copy_io_calls WHERE run_id=? LIMIT 1", (key,)).fetchone():
        if stopping:
            return False  # Earlier endpoint effects still require their own reconciliation.
        resumed_copy(db, row)
    elif any(db.execute(f"SELECT 1 FROM {table} WHERE run_id=? LIMIT 1", (key,)).fetchone()
             for table in ("copy_io_results", "copy_io_bindings", "copy_io_content")):
        raise ValueError("Unexplained run evidence prevents recovery.")
    expected_run = key if row["definition"]["purpose"] == "copy" else None
    if stopping != (row["stop_reason"] is not None) or (
            not stopping and (controller["phase"] != "enrolling" or controller["runtime_run_id"] != expected_run)):
        raise ValueError("The original controller or stop state changed.")
    evidence = {"version": 1, "ticket": ticket, "acquired": acquired[0],
                "recovered_by_generation": generation, "recovered_at": now}
    if launched:
        evidence.update(version=2, checkpoint=checkpoint, cleanup=cleanup)
    db.execute("INSERT INTO copy_io_abandoned_reservations VALUES(?,?,?,?)",
               (key, claim["generation"], canonical(evidence), digest(evidence)))
    if stopping:
        # The successor's lock proves the old executor can no longer launch.
        receipt = dict(claim, kind="copy-io-cleanup", protocol_version=1,
                       intent_sha256=ticket["intent_sha256"], proof="executor-drained-never-launched")
        finish_local(db, receipt, "cancelled", now)
        reconcile_run(db, key, {"version": 1, "kind": "copy-io-reconciliation", **ticket,
            "calls_sha256": calls_sha256(db, key), "endpoints": None, "relay": None}, now)
        return True
    db.execute("DELETE FROM copy_io_launches WHERE run_id=?", (key,))
    db.execute("DELETE FROM copy_io_claims WHERE run_id=?", (key,))
    # Keep generation custody attached to the archived reservation until the
    # next claim. Another worker can then recover even if this one exits first.
    db.execute("UPDATE copy_io_runs SET phase='queued' WHERE run_id=?", (key,))
    return True


def guard_run(db, ticket, now=None, *, control=False):
    row, _ = _ticket(db, ticket)
    if type(control) is not bool:
        raise ValueError("Use an explicit local control mode.")
    if control:
        _scope(db, row)
    else:
        _data(db, row, _clock(now), ticket["claim"]["generation"])
    return details(db, row["run_id"])


def guard_launch(db, ticket, now=None):
    row, _ = _ticket(db, ticket)
    # After commit, the successor only observes the existing job and performs
    # receipt-backed cleanup. Data calls still use the full endpoint guard.
    _data(db, row, _clock(now), ticket["claim"]["generation"], endpoint_permission=not _commit_recovery(db, row))
    return row


def guard_poll(db, ticket, now=None):
    """Trusted local wait guard, never permission to send a data RPC.

    A pending co-located content decision must not fence the controller while
    waiting for the owner. Stop, intent consent, policy, history, lifetime and
    current feature-aware worker checks remain mandatory. Transport continues
    to use guard_call with full endpoint authorization for data operations.
    """
    row, _ = _ticket(db, ticket)
    _data(db, row, _clock(now), ticket["claim"]["generation"], endpoint_permission=False)
    return details(db, row["run_id"])


def authorize_launch(db, ticket, now=None):
    guard_launch(db, ticket, now)
    changed = db.execute("UPDATE copy_io_launches SET launch_possible=1 WHERE run_id=? AND launch_possible=0", (ticket["claim"]["run_id"],)).rowcount
    if changed != 1:
        raise ValueError("This original private launch can be authorized only once.")
    db.execute("UPDATE copy_io_runs SET phase='running' WHERE run_id=?", (ticket["claim"]["run_id"],))
    return ticket


def _current_binding(db, row, side):
    saved = db.execute("SELECT document,document_sha256 FROM copy_io_bindings WHERE run_id=? AND side=? ORDER BY revision DESC LIMIT 1",
                       (row["run_id"], side)).fetchone()
    if saved:
        value = json.loads(saved[0])
        if digest(value) != saved[1]:
            raise ValueError("Binding observation digest differs.")
        return value
    endpoint = row["definition"]["runtime_context"]["endpoints"][side]
    binding = endpoint["binding"]
    return (dict(binding, phase="active", endpoint_epoch=endpoint["epoch"]) if binding is not None else
            {"revision": endpoint["expected_binding_revision"], "token": None, "intent_sha256": None,
             "preview": None, "phase": "unmanaged", "endpoint_epoch": endpoint["epoch"]})


def observe_binding(db, ticket, side, observation, *, control=False, now=None):
    """Record authenticated LOCAL observations, not grant authority for another RPC."""
    row, _ = _ticket(db, ticket, held=False)
    if row["reconciled"]:
        raise ValueError("A reconciled run cannot change its binding evidence.")
    controller = _scope(db, row)
    if side not in SIDES or type(control) is not bool:
        raise ValueError("Unknown binding observation scope.")
    _fields(observation, {"version", "phase", "endpoint_id", "state_id", "endpoint_epoch", "revision", "token", "intent_sha256", "preview"})
    endpoint = row["definition"]["runtime_context"]["endpoints"][side]
    previous = _current_binding(db, row, side)
    preview = _preview(controller, side, observation["preview"])
    if (type(observation["version"]) is not int or observation["version"] != 1
            or observation["endpoint_id"] != endpoint["endpoint_id"] or observation["state_id"] != endpoint["state_id"]
            or observation["intent_sha256"] != digest(preview)
            or preview["expected_binding_revision"] != endpoint["expected_binding_revision"]):
        raise ValueError("Binding observation differs from the original history or exact preview.")
    revision, epoch = _integer(observation["revision"]), _integer(observation["endpoint_epoch"], 1)
    existing = db.execute("SELECT document FROM copy_io_bindings WHERE run_id=? AND side=? AND revision=?",
                          (row["run_id"], side, revision)).fetchone()
    if existing:
        if existing[0] != canonical(observation):
            raise ValueError("An observed revision cannot change.")
        return _json(observation)
    phase = observation["phase"]
    if control:
        if (phase not in {"active", "stopped", "revoked"} or previous["preview"] != preview
                or previous["intent_sha256"] != observation["intent_sha256"]
                or previous["token"] != observation["token"] or previous["token"] != endpoint["proposal_sha256"]
                or revision < previous["revision"] or epoch < previous["endpoint_epoch"]):
            raise ValueError("Control observations cannot adopt another token, intent or successor.")
    elif phase == "prepared":
        if (previous["phase"] not in {"unmanaged", "prepared"} or revision != endpoint["expected_binding_revision"]
                or observation["token"] != previous["token"] or epoch != endpoint["epoch"]):
            raise ValueError("Prepare must preserve the initially captured revision and endpoint epoch.")
    elif phase == "active":
        if (revision != endpoint["expected_binding_revision"] + 1 or epoch != endpoint["epoch"]
                or observation["token"] != endpoint["proposal_sha256"]
                or previous["phase"] not in {"prepared", "active"}
                or previous["preview"] != preview or previous["intent_sha256"] != observation["intent_sha256"]):
            raise ValueError("Observe only the original prepared r-to-r+1 transition.")
    else:
        raise ValueError("Unsupported binding transition.")
    checked = _json(observation)
    db.execute("INSERT INTO copy_io_bindings VALUES(?,?,?,?,?,?)", (row["run_id"], side, revision, canonical(checked), digest(checked), _clock(now)))
    return checked


def _body(db, row, side, request, value):
    if value is None:
        return None
    _fields(value, {"export_id", "export_request_sha256", "header", "block"})
    header = files._header(value["header"])
    manifest = metadata._row(db, row["controller_id"])["definition"]["manifest"]
    if (value["export_id"] != manifest["plan"]["source_id"] or header["export_id"] != value["export_id"]
            or value["export_request_sha256"] != header["request_sha256"] or header["size"] > manifest["request"]["max_bytes"]):
        raise ValueError("The immutable export header differs from the transfer.")
    saved = db.execute("SELECT header,header_sha256 FROM copy_io_content WHERE run_id=?", (row["run_id"],)).fetchone()
    if not saved or saved[0] != canonical(header) or saved[1] != digest(header):
        raise ValueError("Learn the original export header from an authenticated source result first.")
    block = value["block"]
    _fields(block, {"index", "size", "sha256"})
    index = _integer(block["index"], 0, max(0, header["block_count"] - 1))
    size = min(plans.BLOCK_SIZE, header["size"] - index * plans.BLOCK_SIZE)
    if header["block_count"] == 0 or _integer(block["size"], 1, plans.BLOCK_SIZE) != size:
        raise ValueError("Block geometry differs from the captured export.")
    _sha(block["sha256"])
    _integer(request["index"])
    if request.get("index") != index or canonical(request.get("expected", block)) != canonical(block):
        raise ValueError("The exact block descriptor differs from the wire request.")
    if side == "source" and request["operation"] != "block-read" or side == "destination" and request["operation"] not in {"block-write", "verify-block"}:
        raise ValueError("Wrong block direction.")
    return _json(value)


def _descriptor(db, row, sequence, value):
    fields = {"version", "run_id", "sequence", "class", "authority_node_id", "authority_state_id", "controller_id", "controller_epoch",
              "manifest_sha256", "intent_sha256", "peer_node_id", "peer_state_id", "request", "request_sha256", "body", "queue"}
    _fields(value, fields)
    definition = row["definition"]
    controller = metadata._row(db, row["controller_id"])
    manifest = controller["definition"]["manifest"]
    pins = {"run_id": row["run_id"], "sequence": _integer(sequence, 1), "authority_node_id": manifest["origin"],
            "authority_state_id": definition["authority_state_id"], "controller_id": row["controller_id"],
            "controller_epoch": definition["controller_epoch"], "manifest_sha256": definition["manifest_sha256"], "intent_sha256": definition["intent_sha256"]}
    _integer(value["sequence"], 1);_integer(value["controller_epoch"], 1)
    if type(value["version"]) is not int or value["version"] != 1 or any(value[k] != v for k, v in pins.items()):
        raise ValueError("Call descriptor differs from the original controller scope.")
    request = value["request"]
    if not isinstance(request, dict) or value["request_sha256"] != digest(request):
        raise ValueError("The complete wire request and its digest are required.")
    endpoint_id = request.get("request_id", request.get("endpoint_id"))
    if request.get("action") == "copy-binding" and request.get("operation") == "prepare":
        proposal = request.get("proposal")
        endpoint_id = proposal.get("endpoint_id") if isinstance(proposal, dict) else None
    side = next((s for s in SIDES if endpoint_id == manifest["plan"][s + "_id"]), None)
    if side is None:
        raise ValueError("Call endpoint is outside this manifest.")
    endpoint = definition["runtime_context"]["endpoints"][side]
    if value["peer_node_id"] != endpoint["node_id"] or value["peer_state_id"] != endpoint["state_id"]:
        raise ValueError("Call target identity/history differs.")
    action, operation, cls = request.get("action"), request.get("operation"), value["class"]
    if action == "copy-binding":
        base = {"action", "protocol_version", "operation"}
        if type(request.get("protocol_version")) is not int or request["protocol_version"] != 1:
            raise ValueError("Use binding protocol 1.")
        if operation == "status":
            if cls != "observe" or not base | {"endpoint_id"} <= set(request) or not set(request) <= base | {"endpoint_id", "intent_sha256"}:
                raise ValueError("Invalid binding status scope.")
            if request["endpoint_id"] != endpoint["endpoint_id"]:
                raise ValueError("Wrong binding endpoint.")
            if "intent_sha256" in request:
                _sha(request["intent_sha256"])
        elif operation == "prepare":
            _fields(request, base | {"manifest", "proposal", "expected_binding_revision"})
            _integer(request["expected_binding_revision"])
            if (cls != "enrollment" or definition["purpose"] != "enrollment" or canonical(request["manifest"]) != canonical(manifest)
                    or canonical(request["proposal"]) != canonical(metadata._proposal(controller, side))
                    or request["expected_binding_revision"] != endpoint["expected_binding_revision"]):
                raise ValueError("Prepare only the original proposal at captured revision r.")
        elif operation == "bind":
            _fields(request, base | {"endpoint_id", "expected_state_id", "expected_intent_sha256", "expected_binding_revision"})
            _integer(request["expected_binding_revision"])
            observed = _current_binding(db, row, side)
            if (cls != "enrollment" or definition["purpose"] != "enrollment" or observed["phase"] != "prepared"
                    or request["endpoint_id"] != endpoint["endpoint_id"] or request["expected_state_id"] != endpoint["state_id"]
                    or request["expected_intent_sha256"] != observed["intent_sha256"]
                    or request["expected_binding_revision"] != endpoint["expected_binding_revision"]):
                raise ValueError("Bind only the exact observed prepared intent.")
        else:
            raise ValueError("Unsupported binding operation.")
    elif action == "large-files":
        base = {"action", "protocol_version", "operation", "request_id", "expected_state_id"}
        if (type(request.get("protocol_version")) is not int or request["protocol_version"] != 2
                or request.get("request_id") != endpoint["endpoint_id"] or request.get("expected_state_id") != endpoint["state_id"]):
            raise ValueError("Use the exact protocol-2 endpoint and history.")
        if operation in {"status", "blocks"}:
            if cls != "observe" or not base <= set(request) or not set(request) <= base | ({"offset", "limit"} if operation == "blocks" else set()):
                raise ValueError("Invalid endpoint observation.")
            if operation == "blocks":
                _integer(request.get("offset", 0));_integer(request.get("limit", 128), 1, 128)
        else:
            fields = base | {"epoch", "binding_token", "binding_revision"}
            extras = {"bind": {"header"}, "block-read": {"index"}, "block-write": {"index", "expected"}, "verify-block": {"index", "expected"}}
            if operation not in {"reserve", "queue", "bind", "block-read", "block-write", "verify-block", "stop", "resume", "cleanup"}:
                raise ValueError("Unsupported endpoint operation.")
            correlated = operation == "queue" and "commit_run_id" in request
            if correlated:
                fields.add("commit_run_id")
            _fields(request, fields | extras.get(operation, set()))
            if correlated and (side != "destination" or request["commit_run_id"] != row["run_id"]):
                raise ValueError("Correlate only the exact original destination commit.")
            required = "fence" if operation == "stop" else "cleanup" if operation == "cleanup" else "data"
            if cls != required or required == "data" and definition["purpose"] != "copy":
                raise ValueError("Wrong call operation class or immutable purpose.")
            binding = _current_binding(db, row, side)
            if (request["epoch"] != binding["endpoint_epoch"] or request["binding_token"] != binding["token"]
                    or request["binding_token"] != endpoint["proposal_sha256"] or request["binding_revision"] != binding["revision"]):
                raise ValueError("Endpoint operation cannot adopt a successor token, revision or epoch.")
            _integer(request["epoch"], 1);_integer(request["binding_revision"], 1)
            if required == "data" and binding["phase"] != "active":
                raise ValueError("Data requires the original active binding.")
            if operation == "bind":
                header = files._header(request["header"])
                saved = db.execute("SELECT header FROM copy_io_content WHERE run_id=?", (row["run_id"],)).fetchone()
                if side != "destination" or not saved or saved[0] != canonical(header):
                    raise ValueError("Bind only the learned immutable source header.")
            if operation == "queue":
                _fields(value["queue"], {"kind", "previous_job_id"})
                if value["queue"]["kind"] != ("prepare" if side == "source" else "commit"):
                    raise ValueError("Queue kind differs from endpoint role.")
                if value["queue"]["previous_job_id"] is not None:
                    _uuid(value["queue"]["previous_job_id"])
                observed = None
                for saved_call in reversed(calls(db, row["run_id"], max(0, sequence - 128), 128)):
                    descriptor = saved_call["descriptor"]
                    if (descriptor["peer_node_id"] == endpoint["node_id"] and descriptor["request"].get("action") == "large-files"
                            and descriptor["request"].get("operation") == "status" and saved_call["results"]):
                        actual = saved_call["results"][-1]["result"]
                        if actual["kind"] == "ack" and isinstance(actual["result"], dict) and "job" in actual["result"]:
                            observed = actual["result"]["job"]
                            observed = observed["id"] if isinstance(observed, dict) else None
                            break
                else:
                    raise ValueError("Persist a current authenticated endpoint job baseline before queue.")
                if value["queue"]["previous_job_id"] != observed:
                    raise ValueError("The queue baseline differs from the saved endpoint job.")
    else:
        raise ValueError("No shell, arbitrary command or other RPC namespace is allowed.")
    block_operation = action == "large-files" and operation in {"block-read", "block-write", "verify-block"}
    if block_operation:
        if value["body"] is None:
            raise ValueError("Persist the complete immutable block reference before transfer.")
        _body(db, row, side, request, value["body"])
    elif value["body"] is not None:
        raise ValueError("Only block operations accept a durable body reference.")
    if not (action == "large-files" and operation == "queue") and value["queue"] is not None:
        raise ValueError("Only queue operations accept a prior-job baseline.")
    return _json(value)


def begin_call(db, ticket, sequence, descriptor, now=None):
    row, launched = _ticket(db, ticket)
    if not launched:
        raise ValueError("No callable may perform I/O before original launch authorization.")
    checked = _descriptor(db, row, sequence, descriptor)
    control = checked["class"] in {"observe", "fence", "cleanup"}
    guard_run(db, ticket, now, control=control)
    existing = db.execute("SELECT descriptor_sha256 FROM copy_io_calls WHERE run_id=? AND sequence=?", (row["run_id"], sequence)).fetchone()
    handle = {"run_id": row["run_id"], "sequence": sequence, "descriptor_sha256": digest(checked)}
    if existing:
        if existing[0] != handle["descriptor_sha256"]:
            raise ValueError("A journaled call cannot change its complete descriptor.")
        raise ValueError("A journaled call is not permission to resend; read its saved result.")
    previous = db.execute("SELECT MAX(sequence) FROM copy_io_calls WHERE run_id=?", (row["run_id"],)).fetchone()[0]
    if sequence != (previous or 0) + 1 or db.execute("SELECT 1 FROM copy_io_calls WHERE run_id=? AND phase='possibly_sent'", (row["run_id"],)).fetchone():
        raise ValueError("One unresolved syscall and a strictly increasing sequence are required.")
    db.execute("INSERT INTO copy_io_calls VALUES(?,?,?,?, 'possibly_sent',?)", (row["run_id"], sequence, canonical(checked), digest(checked), _clock(now)))
    return handle


def commit_request_job(run_id, request):
    if (request["action"], request["operation"], request.get("commit_run_id")) != ("large-files", "queue", run_id):
        return None
    return plans.commit_job_id(run_id, request["request_id"], request["expected_state_id"], request["epoch"],
                              request["binding_token"], request["binding_revision"])


def _call(db, handle):
    _tx(db);_fields(handle, {"run_id", "sequence", "descriptor_sha256"})
    _uuid(handle["run_id"]);_integer(handle["sequence"], 1);_sha(handle["descriptor_sha256"])
    saved = db.execute("SELECT descriptor,descriptor_sha256,phase FROM copy_io_calls WHERE run_id=? AND sequence=?", (handle["run_id"], handle["sequence"])).fetchone()
    if not saved or saved[1] != handle["descriptor_sha256"] or digest(json.loads(saved[0])) != saved[1]:
        raise ValueError("The exact original call handle differs.")
    return json.loads(saved[0]), saved[2]


def guard_call(db, ticket, handle, now=None):
    descriptor, phase = _call(db, handle)
    if handle["run_id"] != ticket["claim"]["run_id"] or phase != "possibly_sent":
        raise ValueError("Only the original still-unsettled syscall can enter transport.")
    row = guard_run(db, ticket, now, control=descriptor["class"] in {"observe", "fence", "cleanup"})
    # An authenticated observation may have fenced/revised the binding while
    # this exact request waited in the WAL. Validate it again, never rewrite it.
    return _descriptor(db, row, handle["sequence"], descriptor)


def guard_pending_commit(db, ticket, handle):
    row = guard_poll(db, ticket)
    descriptor, phase = _call(db, handle)
    if (handle["run_id"] != row["run_id"] or phase != "possibly_sent"
            or commit_request_job(row["run_id"], descriptor["request"]) is None):
        raise ValueError("Observe only the original unsettled correlated commit.")
    return descriptor


def guard_pending_block(db, ticket, handle):
    row = guard_run(db, ticket)
    descriptor, phase = _call(db, handle)
    request = descriptor["request"]
    if (handle["run_id"] != row["run_id"] or phase != "possibly_sent"
            or (request["action"], request["operation"]) != ("large-files", "block-write")):
        raise ValueError("Verify only the original unsettled block write.")
    return _descriptor(db, row, handle["sequence"], descriptor)


def guard_pending_cleanup(db, ticket, handle):
    row = guard_poll(db, ticket)
    descriptor, phase = _call(db, handle)
    request = descriptor["request"]
    if (handle["run_id"] != row["run_id"] or phase != "possibly_sent"
            or (request["action"], request["operation"]) != ("large-files", "cleanup")):
        raise ValueError("Observe only the original unsettled endpoint cleanup.")
    return _descriptor(db, row, handle["sequence"], descriptor)


def cleanup_matches(descriptor, observation, *, prior=None):
    request = descriptor["request"]
    if (not isinstance(observation, dict) or observation.get("id") != request["request_id"]
            or type(observation.get("version")) is not int or observation["version"] != 2
            or observation.get("state") != "cleaned"
            or type(observation.get("reserved_bytes")) is not int or observation["reserved_bytes"] != 0
            or type(observation.get("epoch")) is not int or observation["epoch"] != request["epoch"] + 1):
        return False
    if prior is None:
        return True
    immutable = ("spec", "request_sha256", "header", "receipt", "job")
    return (isinstance(prior, dict) and prior.get("epoch") == request["epoch"]
            and all(key in prior and key in observation and prior[key] == observation[key] for key in immutable))


def record_cleanup_observation(db, ticket, handle, observation, prior):
    descriptor = guard_pending_cleanup(db, ticket, handle)
    if not cleanup_matches(descriptor, observation, prior=prior):
        raise ValueError("The endpoint did not confirm the original cleanup.")
    _record_recovery_observation(db, handle, "cleanup_observed", observation)


def observed_block_present(descriptor, observation):
    request = descriptor["request"]
    _fields(observation, {"block", "valid"})
    if ((request["action"], request["operation"]) != ("large-files", "block-write")
            or type(observation["valid"]) is not bool
            or canonical(observation["block"]) != canonical(descriptor["body"]["block"])):
        raise ValueError("Block verification must describe the exact unsettled write.")
    return observation["valid"]


def observed_commit_job(run_id, descriptor, observation):
    request = descriptor["request"]
    expected = commit_request_job(run_id, request)
    job = observation.get("job") if isinstance(observation, dict) else None
    if (expected is None or not isinstance(job, dict) or job.get("kind") != "commit" or job.get("id") != expected
            or observation.get("id") != request["request_id"] or observation.get("epoch") != request["epoch"]):
        raise ValueError("The destination does not confirm the derived original commit.")
    return expected


def record_commit_observation(db, ticket, handle, observation):
    descriptor = guard_pending_commit(db, ticket, handle)
    observed_commit_job(handle["run_id"], descriptor, observation)
    learned = db.execute("SELECT header,header_sha256 FROM copy_io_content WHERE run_id=?", (handle["run_id"],)).fetchone()
    header = files._header(observation.get("header"))
    if not learned or tuple(learned) != (canonical(header), digest(header)):
        raise ValueError("The observed commit does not match the originally prepared content.")
    _record_recovery_observation(db, handle, "commit_observed", observation)


def record_block_observation(db, ticket, handle, observation):
    descriptor = guard_pending_block(db, ticket, handle)
    observed_block_present(descriptor, observation)
    _record_recovery_observation(db, handle, "block_observed", observation)


def _record_recovery_observation(db, handle, kind, observation):
    value = _json({"kind": kind, "result": observation})
    db.execute("INSERT INTO copy_io_results VALUES(?,?,?,?,?,?)",
               (handle["run_id"], handle["sequence"], 1, canonical(value), digest(value), _clock(None)))
    db.execute("UPDATE copy_io_calls SET phase='recorded' WHERE run_id=? AND sequence=?",
               (handle["run_id"], handle["sequence"]))


def record_call_result(db, handle, *, result_kind, result, now=None):
    descriptor, _ = _call(db, handle)
    if result_kind not in {"ack", "known_error", "unknown"}:
        raise ValueError("Unknown original RPC result kind.")
    now, value = _clock(now), _json({"kind": result_kind, "result": result})
    previous = db.execute("SELECT document FROM copy_io_results WHERE run_id=? AND sequence=? ORDER BY ordinal", (handle["run_id"], handle["sequence"])).fetchall()
    for old in previous:
        if old[0] == canonical(value):
            return {"result": value, "sha256": digest(value)}
        if json.loads(old[0])["kind"] != "unknown":
            raise ValueError("An authenticated original result cannot change.")
    # Validate learned content before recording any result/checkpoint mutation.
    request, header = descriptor["request"], None
    row = _row(db, handle["run_id"])
    manifest = metadata._row(db, row["controller_id"])["definition"]["manifest"]
    if (result_kind == "ack" and descriptor["peer_node_id"] == manifest["request"]["source"]["node_id"]
            and request["action"] == "large-files" and request["operation"] == "status" and isinstance(result, dict) and result.get("header") is not None):
        header = files._header(result["header"])
        if (header["export_id"] != manifest["plan"]["source_id"] or header["size"] > manifest["request"]["max_bytes"]
                or result.get("request_sha256") != header["request_sha256"]):
            raise ValueError("Authenticated header belongs to another export request.")
        saved = db.execute("SELECT header FROM copy_io_content WHERE run_id=?", (row["run_id"],)).fetchone()
        if saved and saved[0] != canonical(header):
            raise ValueError("The original prepared content cannot change.")
    db.execute("INSERT INTO copy_io_results VALUES(?,?,?,?,?,?)", (handle["run_id"], handle["sequence"], len(previous) + 1, canonical(value), digest(value), now))
    db.execute("UPDATE copy_io_calls SET phase='recorded' WHERE run_id=? AND sequence=?", (handle["run_id"], handle["sequence"]))
    if result_kind != "ack":
        # An error response can follow partial filesystem/SQL/publication effects.
        db.execute("UPDATE copy_io_runs SET phase=CASE WHEN finished IS NULL THEN 'stopping' ELSE phase END,stop_reason=COALESCE(stop_reason,'remote_uncertain') WHERE run_id=?", (handle["run_id"],))
    if header is not None:
        db.execute("INSERT OR IGNORE INTO copy_io_content VALUES(?,?,?)", (row["run_id"], canonical(header), digest(header)))
    return {"result": value, "sha256": digest(value)}


def calls(db, run_id, offset=0, limit=128):
    _row(db, run_id);_integer(offset);_integer(limit, 1, 128)
    result = []
    for sequence, raw, checked, phase in db.execute("SELECT sequence,descriptor,descriptor_sha256,phase FROM copy_io_calls WHERE run_id=? AND sequence>? ORDER BY sequence LIMIT ?", (run_id, offset, limit)):
        descriptor = json.loads(raw)
        if digest(descriptor) != checked:
            raise ValueError("Saved call descriptor digest differs.")
        results = []
        for value, pin in db.execute("SELECT document,document_sha256 FROM copy_io_results WHERE run_id=? AND sequence=? ORDER BY ordinal", (run_id, sequence)):
            document = json.loads(value)
            if digest(document) != pin:raise ValueError("Saved result digest differs.")
            results.append({"result": document, "sha256": pin})
        result.append({"handle": {"run_id": run_id, "sequence": sequence, "descriptor_sha256": checked}, "descriptor": descriptor, "phase": phase, "results": results})
    return result


def calls_sha256(db, run_id):
    _row(db, run_id)
    hasher = sha256();offset = 0
    while True:
        page = calls(db, run_id, offset)
        if not page:break
        for item in page:
            hasher.update((canonical(item) + "\n").encode("ascii"));offset = item["handle"]["sequence"]
    return hasher.hexdigest()


def _copy_checkpoint(db, row):
    """Validate a prefix of acknowledged operations and the original commit identity."""
    checkpoint = CopyCheckpoint()
    hasher = sha256()
    allowed = {"status", "reserve", "bind", "blocks", "block-read", "block-write", "verify-block", "queue", "cleanup"}
    endpoints = row["definition"]["runtime_context"]["endpoints"]
    sides = {endpoint["node_id"]: side for side, endpoint in endpoints.items()}
    queued, publication, destination_status = False, None, None
    latest_status = {}
    while page := calls(db, row["run_id"], checkpoint.sequence):
        for item in page:
            descriptor, results = item["descriptor"], item["results"]
            request = descriptor["request"]
            action, operation = request["action"], request["operation"]
            side = sides.get(descriptor["peer_node_id"])
            correlated = commit_request_job(row["run_id"], request)
            unsettled = item["phase"] == "possibly_sent" and not results
            pending_commit = unsettled and correlated is not None
            pending_block = (unsettled and (action, operation) == ("large-files", "block-write")
                             and destination_status is not None and destination_status.get("block_checkpoint_probe") is True)
            pending_cleanup = unsettled and (action, operation) == ("large-files", "cleanup")
            result = results[0]["result"] if len(results) == 1 else {}
            kind = result.get("kind")
            acknowledged = item["phase"] == "recorded" and (kind == "ack"
                or kind == "commit_observed" and correlated is not None
                or kind == "block_observed" and (action, operation) == ("large-files", "block-write")
                or kind == "cleanup_observed" and (action, operation) == ("large-files", "cleanup"))
            if (item["handle"]["sequence"] != checkpoint.sequence + 1
                    or not (acknowledged or pending_commit or pending_block or pending_cleanup)
                    or checkpoint.pending_commit is not None or checkpoint.pending_block is not None
                    or checkpoint.pending_cleanup is not None
                    or side is None or descriptor["peer_state_id"] != endpoints[side]["state_id"]
                    or not (action == "copy-binding" and operation == "status"
                            or action == "large-files" and operation in allowed)):
                raise ValueError("A copy checkpoint requires acknowledged calls in the original endpoint scope.")
            actual = result.get("result")
            if (action, operation) == ("large-files", "status"):
                latest_status[side] = actual
            if action == "large-files" and operation == "status" and side == "destination":
                if not isinstance(actual, dict) or actual.get("id") != endpoints[side]["endpoint_id"]:
                    raise ValueError("The destination observation belongs to another request.")
                destination_status = actual
                job = actual.get("job")
                if queued:
                    if not isinstance(job, dict) or job.get("kind") != "commit":
                        raise ValueError("The acknowledged commit needs an original job observation.")
                    job_id = _uuid(job.get("id"))
                    if checkpoint.commit_job_id not in {None, job_id}:
                        raise ValueError("The checkpoint cannot adopt a different commit job.")
                    checkpoint.commit_job_id = job_id
                    if (actual.get("receipt") is not None and job.get("state") == "completed"
                            and job.get("cleanup_confirmed") is True and type(job.get("exit_code")) is int
                            and job["exit_code"] == 0):
                        publication = actual["receipt"]
                elif job is not None or actual.get("publication_committed") is True or actual.get("receipt") is not None:
                    raise ValueError("A destination with a commit attempt needs its own queue acknowledgment.")
            elif operation == "queue":
                if (queued or side != "destination" or destination_status is None or "job" not in destination_status
                        or destination_status["job"] is not None
                        or descriptor["queue"] != {"kind": "commit", "previous_job_id": None}
                        or not pending_commit and (not isinstance(actual, dict)
                            or actual.get("id") != endpoints[side]["endpoint_id"] or actual.get("epoch") != request["epoch"])):
                    raise ValueError("Recovery requires one original, acknowledged destination commit.")
                queued = True
                if pending_commit:
                    checkpoint.commit_job_id = correlated
                    checkpoint.pending_commit = item["handle"]
                elif kind == "commit_observed":
                    checkpoint.commit_job_id = observed_commit_job(row["run_id"], descriptor, actual)
                elif actual.get("job_id") is not None:
                    checkpoint.commit_job_id = _uuid(actual["job_id"])
                    if correlated not in {None, checkpoint.commit_job_id}:
                        raise ValueError("The acknowledged identity differs from the original correlated commit.")
            elif operation == "cleanup":
                if publication is None or side in checkpoint.cleaned:
                    raise ValueError("The checkpoint lacks the original post-publication cleanup.")
                prior = latest_status.get(side, {})
                if pending_cleanup:
                    if not isinstance(prior, dict) or prior.get("epoch") != request["epoch"]:
                        raise ValueError("The uncertain cleanup lacks its exact pre-cleanup endpoint status.")
                    checkpoint.pending_cleanup = (item["handle"], prior)
                elif (not cleanup_matches(descriptor, actual, prior=prior if kind == "cleanup_observed" else None)
                        or side == "destination" and actual.get("receipt") != publication):
                    raise ValueError("The checkpoint lacks the original cleanup evidence.")
                else:
                    checkpoint.cleaned[side] = actual
            elif operation != "status" and queued:
                raise ValueError("The checkpoint cannot contain new data effects after commit.")
            elif operation in {"verify-block", "block-write"}:
                block = descriptor["body"]["block"]
                index = block["index"]
                if side != "destination":
                    raise ValueError("The checkpoint block belongs to another destination.")
                if operation == "verify-block":
                    if (index in checkpoint.checked or not isinstance(actual, dict) or set(actual) != {"valid"}
                            or type(actual["valid"]) is not bool):
                        raise ValueError("The checkpoint has an invalid or repeated block verification.")
                    checkpoint.checked[index] = (block, actual["valid"])
                else:
                    if index in checkpoint.written or checkpoint.checked.get(index) != (block, False):
                        raise ValueError("The checkpoint cannot write a different or already confirmed block.")
                    if pending_block:
                        checkpoint.pending_block = item["handle"]
                    elif kind == "block_observed":
                        if observed_block_present(descriptor, actual):
                            checkpoint.written[index] = block
                    elif actual == {"block": block}:
                        checkpoint.written[index] = block
                    else:
                        raise ValueError("The checkpoint lacks the original block acknowledgment.")
            checkpoint.sequence += 1
            hasher.update((canonical(item) + "\n").encode("ascii"))
    if queued and checkpoint.commit_job_id is None:
        raise ValueError("The queue acknowledgment cannot identify the original commit job.")
    checkpoint.calls_sha256 = hasher.hexdigest()
    return checkpoint


def _copy_reservations(db, row):
    for record in db.execute("SELECT generation,document,document_sha256 FROM copy_io_abandoned_reservations "
                             "WHERE run_id=?", (row["run_id"],)):
        evidence = _retired_reservation(row, *record)
        if evidence["version"] == 2:
            yield evidence["checkpoint"]


def _commit_recovery(db, row):
    if row["definition"]["purpose"] != "copy":
        return False
    last = db.execute("SELECT MAX(sequence) FROM copy_io_calls WHERE run_id=?", (row["run_id"],)).fetchone()[0]
    return last is not None and any(snapshot["sequence"] == last and snapshot.get("commit_job_id") is not None
                                    for snapshot in _copy_reservations(db, row))


def resumed_copy(db, row):
    """Restore progress only from a checkpoint confirmed under successor custody."""
    if not db.execute("SELECT 1 FROM copy_io_calls WHERE run_id=? LIMIT 1", (row["run_id"],)).fetchone():
        return CopyCheckpoint()
    if row["definition"]["purpose"] == "copy":
        checkpoint = _copy_checkpoint(db, row)
        if checkpoint.seal() in _copy_reservations(db, row):
            return checkpoint
    raise ValueError("Only a durably confirmed copy checkpoint can continue an original run.")


def _stop_io(db, row, now, reason, *, history=True):
    if row["reconciled"]:
        return
    run_id = row["run_id"]
    claimed = db.execute("SELECT 1 FROM copy_io_claims WHERE run_id=?", (run_id,)).fetchone()
    called = db.execute("SELECT 1 FROM copy_io_calls WHERE run_id=?", (run_id,)).fetchone()
    if history and claimed is None and called is None:
        db.execute("UPDATE copy_io_runs SET phase='finished',stop_reason=?,finished=?,outcome='cancelled',reconciled=1 WHERE run_id=?", (reason, now, run_id))
        db.execute("UPDATE large_copy_controllers SET runtime_run_id=NULL WHERE id=? AND runtime_run_id=?", (row["controller_id"], run_id))
    else:
        db.execute("UPDATE copy_io_runs SET phase=CASE WHEN finished IS NULL THEN 'stopping' ELSE phase END,stop_reason=COALESCE(stop_reason,?) WHERE run_id=?", (reason, run_id))


def request_run_stop(db, run_id, *, expected_controller_epoch, expected_authority_state_id, now=None):
    now = _clock(now)
    row = _row(db, run_id)
    if (_integer(expected_controller_epoch, 1) != row["definition"]["controller_epoch"]
            or _uuid(expected_authority_state_id) != row["definition"]["authority_state_id"]):
        raise ValueError("Stop only the exact original controller run.")
    if not row["reconciled"]:
        controller = _scope(db, row);metadata._stop(db, controller, "stop")
        _stop_io(db, row, _clock(now), "stop")
    return status(db, run_id)


def emergency_stop(db, controller_id, now=None):
    """Owner-local fence works without policy, fresh worker, routes or valid history."""
    now = _clock(now)
    controller = metadata._row(db, controller_id);metadata._stop(db, controller, "emergency")
    result = []
    for key, in db.execute("SELECT run_id FROM copy_io_runs WHERE controller_id=? AND reconciled=0", (controller_id,)).fetchall():
        row = _row(db, key)
        _stop_io(db, row, _clock(now), "emergency", history=row["definition"]["authority_state_id"] == resource_policy.state_id(db))
        result.append(status(db, key))
    return result


def finish_local(db, receipt, outcome, now=None):
    """LOCAL original guardian/executor proof only; releases no endpoint/relay quota."""
    now = _clock(now)
    _fields(receipt, (CLAIM_FIELDS - {"kind"}) | {"kind", "protocol_version", "intent_sha256", "proof"})
    if (type(receipt["protocol_version"]) is not int or receipt["protocol_version"] != 1
            or receipt["kind"] != "copy-io-cleanup" or outcome not in {"completed", "failed", "cancelled", "unconfirmed"}):
        raise ValueError("Use a complete original local cleanup receipt.")
    claim = {name: receipt[name] for name in CLAIM_FIELDS};claim["kind"] = "copy-io"
    ticket = {"claim": claim, "intent_sha256": receipt["intent_sha256"]}
    row, launched = _ticket(db, ticket, held=False)
    allowed = {"never-launched", "guardian-tree-quiescent"} if launched else {"executor-drained-never-launched"}
    if receipt["proof"] not in allowed:
        raise ValueError("The original launch/executor proof kind differs.")
    saved = db.execute("SELECT document,document_sha256 FROM copy_io_cleanup WHERE run_id=?", (row["run_id"],)).fetchone()
    if saved:
        if saved[0] != canonical(receipt) or saved[1] != digest(receipt) or row["outcome"] != outcome:
            raise ValueError("The original local cleanup receipt cannot change.")
        return status(db, row["run_id"])
    db.execute("INSERT INTO copy_io_cleanup VALUES(?,?,?)", (row["run_id"], canonical(receipt), digest(receipt)))
    db.execute("UPDATE copy_io_claims SET released=? WHERE run_id=? AND released IS NULL", (_clock(now), row["run_id"]))
    db.execute("UPDATE copy_io_runs SET phase='finished',finished=?,outcome=? WHERE run_id=?", (_clock(now), outcome, row["run_id"]))
    return status(db, row["run_id"])


def reconcile_run(db, run_id, evidence, now=None):
    """LOCAL verified endpoint/relay barriers only; never Boolean remote assertions."""
    now = _clock(now)
    row = _row(db, run_id);controller = _scope(db, row)
    _fields(evidence, {"version", "kind", "claim", "intent_sha256", "calls_sha256", "endpoints", "relay"})
    if type(evidence["version"]) is not int or evidence["version"] != 1 or evidence["kind"] != "copy-io-reconciliation":
        raise ValueError("Use a structured local reconciliation envelope.")
    ticket = {"claim": evidence["claim"], "intent_sha256": evidence["intent_sha256"]}
    original, _ = _ticket(db, ticket, held=False)
    if original["run_id"] != run_id or row["finished"] is None:
        raise ValueError("Reconcile only after original local cleanup.")
    receipt = db.execute("SELECT document,document_sha256 FROM copy_io_cleanup WHERE run_id=?", (run_id,)).fetchone()
    if not receipt or digest(json.loads(receipt[0])) != receipt[1] or evidence["calls_sha256"] != calls_sha256(db, run_id):
        raise ValueError("Original cleanup or complete call history digest differs.")
    has_calls = db.execute("SELECT 1 FROM copy_io_calls WHERE run_id=?", (run_id,)).fetchone() is not None
    if has_calls:
        _fields(evidence["endpoints"], SIDES)
        for side in SIDES:
            proof = evidence["endpoints"][side]
            _fields(proof, {"node_id", "endpoint_id", "state_id", "epoch", "proposal_sha256", "token", "revision", "proof"})
            _integer(proof["epoch"], 1)
            _integer(proof["revision"])
            endpoint = row["definition"]["runtime_context"]["endpoints"][side]
            binding = _current_binding(db, row, side)
            expected = {name: endpoint[name] for name in ("node_id", "endpoint_id", "state_id", "proposal_sha256")}
            expected.update(epoch=binding["endpoint_epoch"], token=binding["token"], revision=binding["revision"])
            if any(proof[name] != value for name, value in expected.items()):
                raise ValueError("Reconcile only the original endpoint/binding scope.")
            allowed = {"endpoint-quiescent"}
            if row["definition"]["purpose"] == "enrollment":
                ready = metadata.status(db, row["controller_id"], now)
                if ready["enrollment_ready"] and binding["phase"] == "active":allowed.add("binding-confirmed")
            if proof["proof"] not in allowed:
                raise ValueError("The local wrapper must establish the original endpoint barrier.")
        if row["definition"]["purpose"] == "copy":
            expected_relay = {"run_id": run_id, "context_sha256": digest(row["definition"]["runtime_context"]), "proof": "relay-quiescent"}
            if evidence["relay"] != expected_relay:
                raise ValueError("Reconcile only the original fully drained relay.")
        elif evidence["relay"] is not None:
            raise ValueError("Enrollment cannot claim a relay proof.")
    elif evidence["endpoints"] is not None or evidence["relay"] is not None:
        raise ValueError("A never-sent run needs no fabricated remote proof.")
    saved = db.execute("SELECT document FROM copy_io_reconciliations WHERE run_id=?", (run_id,)).fetchone()
    if saved and saved[0] != canonical(evidence):
        raise ValueError("An original reconciliation cannot change.")
    db.execute("INSERT OR IGNORE INTO copy_io_reconciliations VALUES(?,?,?)", (run_id, canonical(_json(evidence)), digest(evidence)))
    db.execute("UPDATE copy_io_runs SET reconciled=1 WHERE run_id=?", (run_id,))
    db.execute("UPDATE large_copy_controllers SET runtime_run_id=NULL WHERE id=? AND runtime_run_id=?",
               (controller["id"], run_id))
    return status(db, run_id)
