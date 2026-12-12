# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Maintain authorized Professional routes and deliver key withdrawals."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, time
from uuid import uuid4

import node_registry
import node_ssh
import nodes
import local_process
from professional import Discovery, observed_address, publish_route, refresh_route, require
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


def _reachable(route, entry, timeout):
    if route.core_state_id is not None:
        node_ssh.core_node_info(route, entry["id"], entry["family"])
    else:
        # A fixed exit status proves the saved host and account accepted SSH.
        node_ssh.run(route, "ssh", ("-nT",), ("exit 0",), subprocess.DEVNULL, timeout=timeout)


def _recovery_candidates(ssh, addresses):
    if "alternate" not in ssh:
        for host in addresses:
            if host != ssh["host"]:
                yield {**ssh, "host": host}
        return

    alternate = node_registry.alternate_ssh(ssh)
    if addresses is None:
        yield alternate
        return

    for route in (ssh, alternate):
        # Discovery can readdress either Wi-Fi route. An explicitly bound route
        # can only use its saved endpoint and its configured source.
        if route.get("bind_address") is not None or route["network"].strip().casefold() not in {"wi-fi", "wifi"}:
            continue
        for host in addresses:
            if host != route["host"]:
                yield {**route, "host": host}


def _recover_unlinked(catalog, origin, entry, route, addresses, stopped):
    import node_enrollment

    pin_path = route.required_files[1]
    pin_content = node_enrollment._pin_bytes(pin_path)
    if not pin_content:
        return "unreachable"
    with TemporaryDirectory(prefix="vincula-desktop-route-") as directory:
        pin = Path(directory).resolve() / "known_hosts"
        pin.write_bytes(pin_content)
        for ssh in _recovery_candidates(entry["ssh"], addresses):
            if stopped():
                break
            candidate = node_registry.ssh_route({**ssh, "known_hosts_file": str(pin)}, node_ssh.EMPTY_CONFIG, entry["id"])
            try:
                _reachable(candidate, entry, 3)
            except RECOVERABLE:
                continue
            if publish_route(catalog, origin, entry, ssh, pin_path, pin_content, stopped):
                return "reconnected"
            break
    return "unreachable"


def _reconnect_addresses(source):
    from professional_desktop import discovery_client

    try:
        discovery = discovery_client()
    except ValueError:
        if source != "neighbors" or not sys.platform.startswith("linux"):
            raise
        # A headless Linux controller may only have a Discovery publisher.
        # Its existing kernel neighbors are sufficient as address candidates.
        argv = ["/usr/sbin/ip", "-j", "-4", "neigh", "show"]
        rows = json.loads(local_process.capture(argv, timeout=5, max_output=65536))
        hosts = [row["dst"] for row in rows if row.get("lladdr")]
        return _valid_reconnect_addresses(tuple(dict.fromkeys(hosts))[:64])
    script = Path(__file__).resolve().with_name("professional_desktop.py")
    argv = [str(discovery.python), "-IB", str(script), "reconnect-candidates"]
    if source != "neighbors":
        argv.append(f"--{source}")
    raw = local_process.capture(argv, timeout=62 if source == "active" else 22, max_output=16384)
    reply = json.loads(raw)
    require(reply["state"] == "reconnect_candidates" and isinstance(reply["addresses"], list)
            and len(reply["addresses"]) <= 64, "Invalid Discovery reconnect candidates.")
    return _valid_reconnect_addresses(reply["addresses"])


def _valid_reconnect_addresses(hosts):
    valid = {}
    for host in hosts:
        require(isinstance(host, str), "Invalid Discovery address.")
        address = IPv4Address(host)
        if not (address.is_loopback or address.is_multicast or address.is_unspecified
                or address.is_link_local or address == IPv4Address("255.255.255.255")):
            valid[str(address)] = None
    return tuple(valid)


def reconnect(catalog, *, targets=None, stopped=lambda: False, sources=("presence", "neighbors", "active")):
    """Verify configured routes and recover endpoints without changing trust."""
    deadline = monotonic() + 95

    def cancelled():
        return stopped() or monotonic() >= deadline

    document = nodes.snapshot(catalog)["registry"]
    if document is None:
        return []
    entries = [entry for entry in document["nodes"] if entry["id"] != document["local"]
               and (targets is None or entry["id"] in targets)]

    def check(entry):
        if "ssh" not in entry:
            return "manual" if "legacy_route" in entry else "unreachable"
        if cancelled():
            return "unreachable"
        try:
            _reachable(_route(entry), entry, 4)
        except RECOVERABLE:
            return "unreachable"
        return "reachable"

    with ThreadPoolExecutor(max_workers=8) as pool:
        states = list(pool.map(check, entries))
        missing = [entry for entry, state in zip(entries, states)
                   if state == "unreachable" and "ssh" in entry]
        linked = [entry for entry in missing if "discovery" in entry["ssh"]]
        remaining = [entry for entry in missing if "discovery" not in entry["ssh"]]
        providers = {}
        associated = {}
        for entry in linked:
            if cancelled():
                break
            link = _route(entry).discovery
            provider = (link.controller_id, link.python, link.state_directory)
            if provider not in providers:
                providers[provider] = _observed_nodes(*provider)
            observation = providers[provider].get(link.node_id)
            if observation is not None:
                associated[entry["id"]] = observed_address(observation)

        def recover_linked(entry):
            try:
                address = associated.get(entry["id"])
                if address is not None and not cancelled() and refresh_route(
                        catalog, document["local"], entry, _route(entry), address, cancelled):
                    return "reconnected"
            except RECOVERABLE:
                pass
            return "unreachable"

        recovered = dict(zip((entry["id"] for entry in linked), pool.map(recover_linked, linked)))
        def recover(entry, addresses):
            try:
                return _recover_unlinked(catalog, document["local"], entry, _route(entry), addresses, cancelled)
            except RECOVERABLE:
                return "unreachable"

        def recover_remaining(entries, addresses):
            recovered.update(zip((entry["id"] for entry in entries), pool.map(
                lambda entry: recover(entry, addresses), entries)))
            return [entry for entry in remaining if recovered.get(entry["id"]) != "reconnected"]

        alternates = [entry for entry in remaining if "alternate" in entry["ssh"]]
        remaining = recover_remaining(alternates, None)
        checked = set()
        for source in sources:
            if not remaining or cancelled():
                break
            try:
                addresses = tuple(address for address in _reconnect_addresses(source) if address not in checked)
            except (*RECOVERABLE, local_process.CleanupUnconfirmed):
                continue
            checked.update(addresses)
            if addresses:
                remaining = recover_remaining(remaining, addresses)
    return [{"id": entry["id"], "label": entry["label"], "state": recovered.get(entry["id"], state)}
            for entry, state in zip(entries, states)]


def reconcile_wifi(catalog, stopped=lambda: False):
    """Repair enrolled Wi-Fi routes that predate a Discovery association."""
    document = nodes.snapshot(catalog)["registry"]
    if stopped() or document is None:
        return
    targets = set()
    for entry in document["nodes"]:
        ssh = entry.get("ssh", {})
        routes = [ssh, ssh["alternate"]] if "alternate" in ssh else [ssh]
        if "discovery" in ssh or not any(
            (route.get("network") or "").strip().casefold() in {"wi-fi", "wifi"} and route.get("bind_address") is None
            for route in routes
        ):
            continue
        try:
            IPv4Address(ssh["host"])
        except ValueError:
            continue
        if _route(entry).configured():
            targets.add(entry["id"])
    if targets:
        reconnect(catalog, targets=targets, stopped=stopped, sources=("presence", "neighbors"))
