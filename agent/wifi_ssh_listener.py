# SPDX-License-Identifier: GPL-3.0-or-later

"""Refresh a dedicated, unprivileged OpenSSH listener on approved Wi-Fi profiles."""

import argparse
from collections import Counter
from contextlib import ExitStack
import fcntl
from functools import cache
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile
from time import monotonic, sleep
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))

from professional_inventory import active_arp, arp_links
import transfer_storage as storage


MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
ARP_REPLY = re.compile(r"(?:Unicast|Broadcast) reply from ([0-9.]+) \[([0-9A-Fa-f:]+)\]")
KEY_SOURCE = re.compile(rb'^from="([0-9.]+)"(?=[, \t])')
UNIT = re.compile(r"[a-zA-Z0-9_.-]+\.service")
SAFE_PATH = re.compile(r"/[A-Za-z0-9/_.-]+")
LOOPBACK = IPv4Address("127.0.0.1")


def command(*argv, timeout=6):
    return subprocess.check_output(argv, timeout=timeout, text=True, env=dict(os.environ, LC_ALL="C"))


def read_private(path):
    with storage._open(path, private=True) as stream:
        value = stream.read(65537)
    if len(value) > 65536:
        raise ValueError(f"Configuration file is too large: {path.name}.")
    return value


def policy_path(value):
    if not isinstance(value, str) or not SAFE_PATH.fullmatch(value):
        raise ValueError("Use absolute listener paths without shell or OpenSSH metacharacters.")
    return Path(value)


def load_policy(path):
    storage._directory(path.parent, private=True)
    raw = json.loads(read_private(path))
    if not isinstance(raw, dict):
        raise ValueError("Invalid Wi-Fi listener policy fields.")
    common = {"profiles", "service", "sshd", "config"}
    legacy = raw.keys() == common | {"peer_macs", "keys"}
    if legacy:
        peers = [{"macs": raw.pop("peer_macs"), "keys": raw.pop("keys")}]
    elif raw.keys() == common | {"peers"}:
        peers = raw.pop("peers")
    else:
        raise ValueError("Invalid Wi-Fi listener policy fields.")
    profiles = raw["profiles"]
    if (not isinstance(profiles, list) or not 1 <= len(profiles) <= 16
            or any(not isinstance(value, str) or str(UUID(value)) != value for value in profiles)
            or not isinstance(raw["service"], str) or not UNIT.fullmatch(raw["service"])):
        raise ValueError("Invalid approved profiles or user service.")
    if not isinstance(peers, list) or not 1 <= len(peers) <= 8:
        raise ValueError("Select one to eight paired Wi-Fi computers.")
    raw["sshd"], raw["config"] = (policy_path(raw[field]) for field in ("sshd", "config"))
    files = {path, raw["config"]}
    seen_macs = set()
    for peer in peers:
        if not isinstance(peer, dict) or set(peer) != {"macs", "keys"}:
            raise ValueError("Each paired computer requires its own MACs and key file.")
        macs = peer["macs"]
        if (not isinstance(macs, list) or not 1 <= len(macs) <= 8
                or any(not isinstance(value, str) or not MAC.fullmatch(value) for value in macs)
                or len(set(macs)) != len(macs) or seen_macs.intersection(macs)):
            raise ValueError("Each approved interface must identify just one paired computer.")
        seen_macs.update(macs)
        peer["keys"] = policy_path(peer["keys"])
        files.add(peer["keys"])
    if len(files) != len(peers) + 2 or any(file.parent != path.parent for file in files):
        raise ValueError("Keep the policy, configuration and source keys in distinct private files.")
    return {**raw, "peers": peers, "legacy": legacy}


def select_scope(profiles):
    scopes = [scope for scope in arp_links() if scope["profile"] in profiles]
    return scopes[0] if len(scopes) == 1 else None


def peer_addresses(rows, scope, macs):
    network = IPv4Network(scope["network"])
    reserved = {network.network_address, network.broadcast_address, IPv4Address(scope["bind"])}
    matches = set()
    for row in rows:
        if str(row.get("mac", "")).lower() not in macs:
            continue
        address = IPv4Address(row["address"])
        if address in network and address not in reserved:
            matches.add(address)
    return matches


def verify_neighbor(scope, address, macs):
    try:
        observed = command("/usr/bin/arping", "-f", "-w", "1", "-I", scope["interface"], "-s", scope["bind"],
                           str(address), timeout=2)
    except (OSError, subprocess.SubprocessError):
        return False
    found = {match[2].lower() for line in observed.splitlines() if (match := ARP_REPLY.match(line))
             and match[1] == str(address)}
    return len(found) == 1 and found <= set(macs)


def scan_scope(scope):
    deadline = monotonic() + 40
    report = active_arp(scope, lambda: monotonic() >= deadline, resolve_names=False)
    return report["devices"] if report["status"] == "complete" else []


def address_for(scope, macs, hints=(), *, scan=scan_scope):
    if scope is None:
        return None
    rows = json.loads(command("/usr/sbin/ip", "-j", "-4", "neigh", "show", "dev", scope["interface"]))
    candidates = peer_addresses(({"address": row["dst"], "mac": row.get("lladdr")} for row in rows), scope, macs)
    if not candidates:
        network = IPv4Network(scope["network"])
        candidates = {hint for hint in hints if hint in network and hint not in {
            network.network_address, network.broadcast_address, IPv4Address(scope["bind"])}}
    if len(candidates) == 1:
        candidate, = candidates
        if verify_neighbor(scope, candidate, macs):
            return candidate
    addresses = peer_addresses(scan(scope), scope, macs)
    if len(addresses) == 1:
        return next(iter(addresses))
    return None


def restricted_keys(original):
    lines = [line for line in original.splitlines() if line.strip() and not line.lstrip().startswith(b"#")]
    if not lines or any(not KEY_SOURCE.match(line) or line.split(b" ssh-ed25519 ", 1)[0].count(b'from="') != 1
                        or not line.partition(b" ssh-ed25519 ")[2].strip() for line in lines):
        raise ValueError("Expected a dedicated key file with one source restriction per entry.")
    return lines


def render_keys(original, peer):
    lines = restricted_keys(original)
    if peer is None:
        return b""
    option = f'from="{peer}"'.encode("ascii")
    return b"".join(KEY_SOURCE.sub(option, line, count=1) + b"\n" for line in lines)


def allowed_users(account, peers):
    return [f"{account}@{peer}" for peer in peers or (LOOPBACK,)]


def render_config(original, bind, peers, key_file, account):
    sources = {b"listenaddress": str(bind), b"allowusers": " ".join(allowed_users(account, peers)),
               b"authorizedkeysfile": str(key_file)}
    lines = []
    for line in original.splitlines(keepends=True):
        fields = line.split(None, 1)
        field = fields[0].lower() if fields else b""
        if field in {b"include", b"match"}:
            raise ValueError("Use an independent OpenSSH configuration without Include or Match.")
        if field in sources:
            lines.append(field + b" " + sources.pop(field).encode("ascii") + b"\n")
        elif field in {b"listenaddress", b"allowusers", b"authorizedkeysfile"}:
            raise ValueError("Expected just one directive for each managed field.")
        else:
            lines.append(line)
    if sources:
        raise ValueError("The dedicated OpenSSH config is missing a managed directive.")
    return b"".join(lines)


def staged_file(directory, content):
    with NamedTemporaryFile(dir=directory, prefix=".wifi-ssh-", delete=False) as staged:
        staged.write(content)
        staged.flush()
        os.fsync(staged.fileno())
        return Path(staged.name)


def validate_sshd(policy, config, keys, bind, peers, account):
    sample = peers[0] if peers else LOOPBACK
    raw = command(str(policy["sshd"]), "-T", "-f", str(config), "-C",
                  f"user={account},addr={sample},host=localhost,laddr={bind}")
    options = {}
    for line in raw.splitlines():
        field, value = line.split(None, 1)
        options.setdefault(field.lower(), []).append(value)
    port, = map(int, options["port"])
    expected = {"listenaddress": f"{bind}:{port}",
                "authorizedkeysfile": str(keys), "authenticationmethods": "publickey",
                "pubkeyauthentication": "yes", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
                "permitrootlogin": "no", "hostbasedauthentication": "no", "trustedusercakeys": "none",
                "authorizedkeyscommand": "none", "allowtcpforwarding": "no", "allowstreamlocalforwarding": "no",
                "allowagentforwarding": "no"}
    if (not 1024 <= port <= 65535 or options.get("allowusers") != allowed_users(account, peers)
            or any(options.get(key) != [value] for key, value in expected.items())):
        raise ValueError("The effective OpenSSH listener, source policy or authentication settings differ.")
    command(str(policy["sshd"]), "-t", "-f", str(config))
    return port


def socket_inode(unit, bind, port):
    rows = command("/usr/bin/ss", "-H", "-4", "-ltne", "sport", "=", f":{port}").splitlines()
    for row in rows:
        columns = row.split()
        if (len(columns) >= 5 and columns[3] == f"{bind}:{port}"
                and any(part.startswith("cgroup:") and part.endswith(f"/{unit}") for part in columns[5:])):
            return next((part[4:] for part in columns[5:] if part.startswith("ino:")), None)
    return None


def verify_service(policy):
    unit = policy["service"]
    configured = command("/usr/bin/systemctl", "--user", "show", "-p", "ExecStart", "--value", unit)
    expected = f"argv[]={policy['sshd']} -D -e -f {policy['config']} ;"
    if expected not in configured:
        raise ValueError("The selected unit does not run the dedicated listener configuration.")


def reload_listener(unit, bind, port):
    previous = socket_inode(unit, bind, port)
    state = command("/usr/bin/systemctl", "--user", "show", "-p", "ActiveState", "--value", unit).strip()
    if state == "active":
        command("/usr/bin/systemctl", "--user", "kill", "--kill-whom=main", "--signal=HUP", unit)
    else:
        command("/usr/bin/systemctl", "--user", "start", unit)
    until = monotonic() + 4
    while monotonic() < until:
        current = socket_inode(unit, bind, port)
        if current is not None and current != previous:
            return
        sleep(.1)
    raise RuntimeError("The dedicated OpenSSH listener did not become ready.")


def paired_sources(policy):
    sources = {peer["keys"]: read_private(peer["keys"]) for peer in policy["peers"]}
    seen_keys = set()
    for original in sources.values():
        keys = {line.split(b" ssh-ed25519 ", 1)[1].split(None, 1)[0] for line in restricted_keys(original)}
        if seen_keys.intersection(keys):
            raise ValueError("A source key is assigned to more than one paired computer.")
        seen_keys.update(keys)
    return sources


def resolve_peers(policy, scope, sources):
    @cache
    def scan_once():
        return scan_scope(scope)

    candidates = []
    for peer in policy["peers"]:
        original = sources[peer["keys"]]
        hints = [IPv4Address(KEY_SOURCE.match(line)[1].decode("ascii")) for line in restricted_keys(original)]
        candidates.append(address_for(scope, peer["macs"], hints, scan=lambda _scope: scan_once()))
    counts = Counter(candidates)
    return tuple(peer if peer is not None and counts[peer] == 1 else None for peer in candidates)


def reconcile(policy, apply):
    config = policy["config"]
    original = read_private(config)
    source_keys = paired_sources(policy)
    account = pwd.getpwuid(os.getuid()).pw_name
    verify_service(policy)
    scope = select_scope(policy["profiles"])
    candidates = resolve_peers(policy, scope, source_keys)
    peers = tuple(peer for peer in candidates if peer is not None)
    bind = IPv4Address(scope["bind"]) if peers else LOOPBACK
    public = b"".join(
        render_keys(source_keys[peer["keys"]], address)
        for peer, address in zip(policy["peers"], candidates, strict=True)
    )
    key_file = config.with_name(f"{config.name}.keys-{sha256(public).hexdigest()}")
    updated = render_config(original, bind, peers, key_file, account)
    receipt = config.with_name(config.name + ".applied")
    digest = sha256(updated).hexdigest().encode("ascii")
    if apply and not key_file.exists():
        staged_file(config.parent, public).replace(key_file)
    if apply and read_private(key_file) != public:
        raise ValueError("Existing generated key file does not match the paired source policy.")
    draft = staged_file(config.parent, updated)
    try:
        port = validate_sshd(policy, draft, key_file, bind, peers, account)
        changed = updated != original
        loaded = read_private(receipt) if receipt.exists() else None
        if apply and (changed or loaded != digest or socket_inode(policy["service"], bind, port) is None):
            if (select_scope(policy["profiles"]) != scope or read_private(config) != original
                    or any(read_private(path) != value for path, value in source_keys.items())):
                raise ValueError("Network or listener configuration changed during reconciliation.")
            if changed:
                draft.replace(config)
            reload_listener(policy["service"], bind, port)
            staged_file(config.parent, digest).replace(receipt)
        result = {"listener": f"{bind}:{port}", "changed": changed}
        if policy.get("legacy"):
            result["peer"] = str(peers[0]) if peers else None
        else:
            result["peers"] = [str(peer) for peer in peers]
        return result
    finally:
        draft.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("Run this command as the listener account, without sudo.")
    policy = load_policy(args.policy)
    lock = args.policy.with_name(args.policy.name + ".lock")
    with ExitStack() as stack:
        try:
            file = stack.enter_context(storage._open(lock, write=True, create=True, private=True))
        except FileExistsError:
            file = stack.enter_context(storage._open(lock, write=True, private=True))
        fcntl.flock(file, fcntl.LOCK_EX)
        print(json.dumps(reconcile(policy, args.apply)))


if __name__ == "__main__":
    main()
