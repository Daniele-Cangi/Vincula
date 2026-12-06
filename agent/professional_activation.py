# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Resume a Professional association after the controller accepts the receiver."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import time
from uuid import uuid4

import nodes
import node_setup
import professional
import transfer_storage as storage

RECORD_LIMIT = 160 * 1024
RECOVERABLE = (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError)


def _directory(catalog, *, create=False):
    key = sha256(os.fsencode(catalog)).hexdigest()
    return storage._directory(catalog.parent / ("professional-activation-" + key), create=create, private=True)


def _load(path):
    try:
        with storage._open(path, private=True) as stream:
            raw = stream.read(RECORD_LIMIT + 1)
    except FileNotFoundError:
        return None
    professional.require(len(raw) <= RECORD_LIMIT, "The Professional activation record exceeds its limit.")
    return json.loads(raw, object_pairs_hook=professional._unique_manifest_keys)


def _save(path, value, *, replace=False):
    raw = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    professional.require(len(raw) <= RECORD_LIMIT, "The Professional activation record exceeds its limit.")
    stage = path.parent / (".activation-" + uuid4().hex)
    try:
        with storage._open(stage, create=True, write=True, private=True) as stream:
            if stream.write(raw) != len(raw):
                raise OSError("Incomplete Professional activation record.")
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(stage, path)
        else:
            storage.publish_new(stage, path)
        storage._sync_directory(path.parent)
    finally:
        stage.unlink(missing_ok=True)


def prepare(catalog, exchange, receiver, connection, release_directory, endpoint_index):
    """Preserve the accepted offer before returning its acknowledgement."""
    before = nodes.snapshot(catalog)
    professional.require(before["registry"] is not None and before["registry"]["local"] == exchange.origin,
                         "The original Core controller catalog changed.")
    session = exchange.association["session_id"]
    invitation = receiver["invitation"]
    planned = node_setup.plan(
        catalog, operation_id=session, expected_revision=before["revision"],
        invitation=invitation, expected_fingerprint=invitation["ssh_host_key"]["fingerprint"],
        endpoint_index=endpoint_index, local_connection=connection, requested_profile="full", authorized_roots=[])
    record = {
        "version": 1, "plan": planned["plan"], "plan_sha256": planned["plan_sha256"],
        "state_id": receiver["state_id"], "discovery_node": receiver["node_id"],
        "controller": exchange.association["controller_id"], "python": str(exchange.discovery.python),
        "discovery_state": str(exchange.discovery.state), "release": exchange.release,
        "release_dir": str(release_directory), "artifact_sha256": exchange.approved_digest, "grant": None,
    }
    path = _directory(catalog, create=True) / (session + ".pending")
    try:
        _save(path, record)
    except FileExistsError:
        previous = _load(path)
        professional.require(previous is not None and {**previous, "grant": None} == record,
                             "The saved Professional activation differs from this offer.")


def _current_plan(catalog, plan, digest):
    before = nodes.snapshot(catalog)
    registry = before["registry"]
    professional.require(registry is not None and registry["local"] == plan["origin_id"],
                         "The original Core controller catalog changed.")
    if (before["revision"] == plan["expected_revision"]
            or any(entry["id"] == plan["node_id"] for entry in registry["nodes"])):
        # The existing publication is allowed only if its pin and route match
        # exactly, including when a previous attempt lost the response.
        return plan, digest
    # Another node may have been added since this offer was accepted. Renew
    # only the local revision precondition while preserving every pairing input.
    request = plan["requested_owner_configuration"]
    updated = node_setup.plan(
        catalog, operation_id=plan["operation_id"], expected_revision=before["revision"],
        invitation=plan["invitation"], expected_fingerprint=plan["expected_fingerprint"],
        endpoint_index=plan["endpoint_index"], local_connection=plan["local_connection"],
        requested_profile=request["profile"], authorized_roots=request["authorized_roots"])
    professional.require(updated["plan"] == {**plan, "expected_revision": before["revision"]},
                         "The Professional setup plan changed.")
    return updated["plan"], updated["plan_sha256"]


def _complete(catalog, path, session, record):
    professional.require(type(record) is dict and type(record.get("version")) is int and record["version"] == 1,
                         "Invalid Professional activation record.")
    plan = node_setup.reviewed_plan(catalog, record["plan"], record["plan_sha256"])
    professional.require(plan["operation_id"] == session, "The Professional activation operation changed.")
    state = professional.identity(record["state_id"])
    controller = professional.identity(record["controller"])
    node = professional.identity(record["discovery_node"])
    client = professional.Discovery(record["python"], record["discovery_state"])
    association = client.pairing("status", session)
    professional.require(association["controller_id"] == controller and association["node_id"] == node,
                         "The Discovery activation identity changed.")
    if association["state"] == "revoked":
        return {"status": "revoked", "operation_id": session}
    professional.require(association["state"] == "associated", "A live Discovery association is required.")
    plan, plan_digest = _current_plan(catalog, plan, record["plan_sha256"])
    release = record["release"]
    release_dir = Path(record["release_dir"])
    digest = record["artifact_sha256"]
    grant = record["grant"]
    if grant is None or grant["grant"]["expires_at"] <= time():
        grant = client.runtime(node, release, release_dir, digest)
    if grant != record["grant"] or plan_digest != record["plan_sha256"]:
        # Discovery binds a receipt to this exact pass and operation UUID.
        # Save the pass before any call that could consume it.
        _save(path, {**record, "grant": grant, "plan": plan, "plan_sha256": plan_digest}, replace=True)
    with TemporaryDirectory(prefix="vincula-core-provision-") as directory:
        grant_path = Path(directory) / "grant.json"
        with storage._open(grant_path, create=True, write=True, private=True) as stream:
            stream.write(json.dumps(grant, ensure_ascii=True).encode("ascii"))
        return client.verify_destination(
            catalog, plan, plan_digest, session=session, state_id=state, release=release,
            release_directory=release_dir, approved_digest=digest, grant=grant_path, activate=True)


def activate(catalog, session):
    """Activate the saved plan once, or recover its original publication result."""
    catalog = Path(catalog).resolve()
    session = professional.identity(session)
    directory = _directory(catalog)
    path = directory / (session + ".pending")
    receipt = directory / (session + ".result")
    with nodes._edit_lock(path):
        result = _load(receipt)
        if result is None:
            record = _load(path)
            professional.require(record is not None, "No accepted offer exists for this session.")
            result = _complete(catalog, path, session, record)
            _save(receipt, result)
        path.unlink(missing_ok=True)
        return result


def reconcile(catalog, stopped):
    """Retry accepted offers as part of the controller's existing MCP maintenance."""
    catalog = Path(catalog).resolve()
    try:
        directory = _directory(catalog)
    except FileNotFoundError:
        return
    for path in directory.glob("*.pending"):
        if stopped():
            return
        try:
            activate(catalog, path.stem)
        except RECOVERABLE:
            continue
