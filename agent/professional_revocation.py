# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Maintain authorized Professional routes and deliver key withdrawals."""

from hashlib import sha256
import json
import os
import subprocess
from time import time
from uuid import uuid4

import node_registry
import node_ssh
import nodes
from professional import Discovery, observed_address, refresh_route, require
import transfer_storage as storage


RETRY_SECONDS = 60
RECORD_LIMIT = 4096
RECOVERABLE = (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError)


def _route(entry):
    return node_registry.ssh_route(entry["ssh"], node_ssh.EMPTY_CONFIG, entry["id"])


def _association(origin, entry, route):
    return {"node_id": entry["id"], "controller_id": origin, "state_id": route.core_state_id,
            "discovery_controller_id": route.discovery.controller_id, "discovery_node_id": route.discovery.node_id}


def _read_record(path, binding):
    try:
        with storage._open(path, private=True) as stream:
            raw = stream.read(RECORD_LIMIT + 1)
    except FileNotFoundError:
        return None
    require(len(raw) <= RECORD_LIMIT, "The Professional withdrawal record is too large.")
    record = json.loads(raw)
    require(isinstance(record, dict) and record.get("binding") == binding,
            "The Professional withdrawal record belongs to a different association.")
    confirmed = {"binding": binding, "receipt": _receipt(binding)}
    if "receipt" in record:
        require(record == confirmed, "The Professional withdrawal receipt is invalid.")
    else:
        require(record.keys() == {"binding", "retry_after"} and type(record["retry_after"]) is int,
                "The Professional withdrawal retry time is invalid.")
    return record


def _write_record(path, record, *, replace):
    data = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    stage = path.parent / (".withdrawal-" + uuid4().hex)
    try:
        with storage._open(stage, private=True, create=True, write=True) as stream:
            if stream.write(data) != len(data):
                raise OSError("Incomplete Professional withdrawal record.")
            os.fsync(stream.fileno())
        if replace:
            os.replace(stage, path)
        else:
            storage.publish_new(stage, path)
        storage._sync_directory(path.parent)
    finally:
        stage.unlink(missing_ok=True)


def _receipt(binding):
    return {**{name: binding[name] for name in ("node_id", "controller_id", "state_id")}, "withdrawn": True}


def _attempt(catalog, origin, entry, route, *, immediate=False, stopped=lambda: False):
    binding = _association(origin, entry, route)
    key = sha256(json.dumps(binding, sort_keys=True).encode("ascii")).hexdigest()
    directory = storage._directory(catalog.parent / "professional-withdrawals", create=True, private=True)
    record_path = directory / (key + ".json")
    pending = {"node_id": entry["id"], "status": "withdrawal_unconfirmed"}
    with nodes._edit_lock(record_path):
        record = _read_record(record_path, binding)
        if record is not None and "receipt" in record:
            return {"node_id": entry["id"], "status": "key_withdrawn", "receipt": record["receipt"]}
        if stopped() or (record and not immediate and time() < record["retry_after"]):
            return pending
        current = nodes.snapshot(catalog)["registry"]
        require(current is not None and current["local"] == origin and entry in current["nodes"],
                "The Professional Core route changed. Retry against the current catalog.")
        _write_record(record_path, {"binding": binding, "retry_after": int(time()) + RETRY_SECONDS},
                      replace=record is not None)
        try:
            receipt = node_ssh.withdraw_core_route(route, entry["id"], origin)
        except RECOVERABLE:
            return pending
        require(receipt == _receipt(binding), "The Core receiver returned a mismatched withdrawal receipt.")
        _write_record(record_path, {"binding": binding, "receipt": receipt}, replace=True)
        return {"node_id": entry["id"], "status": "key_withdrawn", "receipt": receipt}


def revoke_route(catalog, node_id):
    """Revoke one owner-selected association and try to withdraw its receiver key."""
    registry = nodes.snapshot(catalog)["registry"]
    require(registry is not None and node_id != registry["local"], "Select a remote Professional Core node.")
    entry = next((node for node in registry["nodes"] if node["id"] == node_id), None)
    require(entry is not None and "discovery" in entry.get("ssh", {}), "Select a linked Professional Core node.")
    route = _route(entry)
    link = route.discovery
    require(link is not None, "Select a linked Professional Core node.")
    if node_ssh.discovery_authorization(link) == "associated":
        client = Discovery(link.python, link.state_directory)
        response = client.call("revoke", **{"node-id": link.node_id})
        require(response == {"status": "revoked", "node_id": link.node_id},
                "Discovery did not confirm revocation of this node.")
    return _attempt(catalog, registry["local"], entry, route, immediate=True)


def reconcile(catalog, stopped=lambda: False):
    """Process withdrawals first, then recover unreachable paired routes."""
    registry = nodes.snapshot(catalog)["registry"]
    if registry is None:
        return
    providers = {}
    refresh = []
    for entry in registry["nodes"]:
        if stopped():
            return
        if "discovery" not in entry.get("ssh", {}):
            continue
        route = _route(entry)
        link = route.discovery
        provider = (link.controller_id, link.python, link.state_directory)
        if provider not in providers:
            providers[provider] = _observed_nodes(*provider)
        observation = providers[provider].get(link.node_id)
        if observation is None:
            continue
        try:
            if observation["authorization"] == "revoked":
                _attempt(catalog, registry["local"], entry, route, stopped=stopped)
            elif (address := observed_address(observation)) is not None and str(address) != route.destination:
                refresh.append((entry, route, address))
        except RECOVERABLE:
            continue
    for entry, route, address in refresh:
        if stopped():
            return
        try:
            refresh_route(catalog, registry["local"], entry, route, address, stopped)
        except RECOVERABLE:
            continue


def _observed_nodes(controller, python, state):
    try:
        view = Discovery(python, state).read_snapshot()
        if view["controller_id"] == controller:
            rows = {row["node_id"]: row for row in view["nodes"]}
            if len(rows) == len(view["nodes"]):
                return rows
    except RECOVERABLE:
        pass
    return {}
