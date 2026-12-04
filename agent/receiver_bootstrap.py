# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Prepare a Linux Core receiver from a locally authorized Ed25519 public key."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import shlex
import signal
import sqlite3
import subprocess
import sys
from time import monotonic, sleep
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
import local_setup
import node_access
import node_enrollment
import node_owner
import nodes
import transfer_storage


KEYS_FILE = "core-authorized-keys"
HEADER = b"# Vincula Core SSH authorizations v1\n"
MAX_BYTES = 64 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical_id(value):
    require(isinstance(value, str) and str(UUID(value)) == value, "Use a canonical UUID.")
    return value


def owner_only():
    require(sys.platform.startswith("linux") and os.getuid() == os.geteuid() and os.getuid() != 0,
            "Run receiver preparation as the Linux worker account.")


def command_prefix(catalog, state_id):
    command = shlex.join(["/usr/bin/env", "HOME=" + str(Path.home()), sys.executable, "-I", "-B",
                          str(jobs.ROOT / "jobs.py"), "core-stdin", "--catalog", str(catalog),
                          "--state-id", state_id])
    require(command.isprintable(), "Use worker and catalog paths without control characters.")
    quoted = command.replace('"', '\\"')
    return f'restrict,command="{quoted}" ssh-ed25519 '.encode("utf-8")


@contextmanager
def authorization_lock(root):
    import fcntl

    path = root / ".core-authorizations.lock"
    with ExitStack() as cleanup:
        try:
            stream = cleanup.enter_context(transfer_storage._open(path, create=True, write=True, private=True))
        except FileExistsError:
            stream = cleanup.enter_context(transfer_storage._open(path, write=True, private=True))
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def read_keys(path, prefix):
    try:
        with transfer_storage._open(path, private=True) as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None, {}
    require(len(raw) <= MAX_BYTES and raw.startswith(HEADER), "The managed SSH authorization file is invalid.")
    entries = {}
    for line in raw[len(HEADER):].splitlines(keepends=True):
        require(line.startswith(prefix) and line.endswith(b"\n"),
                "The SSH authorization is bound to another command or runtime.")
        key, marker = line[len(prefix):-1].decode("ascii").split(" ", 1)
        require(marker.startswith("vincula-core:"), "The SSH authorization marker is invalid.")
        controller = canonical_id(marker.removeprefix("vincula-core:"))
        parsed = node_enrollment.ed25519_public_key("ssh-ed25519 " + key)
        require(controller not in entries and parsed not in entries.values(), "Duplicate receiver authorization.")
        entries[controller] = parsed
    return raw, entries


def write_keys(path, prefix, original, entries):
    record = HEADER + b"".join(prefix + f"{key['key']} vincula-core:{controller}\n".encode("ascii")
                               for controller, key in sorted(entries.items()))
    require(len(record) <= MAX_BYTES and all(len(line) < 8192 for line in record.splitlines()),
            "The receiver SSH authorizations exceed the OpenSSH input limits.")
    stage = path.parent / (".core-keys-" + uuid4().hex)
    try:
        with transfer_storage._open(stage, create=True, write=True, private=True) as stream:
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        if original is None:
            transfer_storage.publish_new(stage, path)
        else:
            require(read_keys(path, prefix)[0] == original, "The SSH authorization file changed.")
            os.replace(stage, path)
        transfer_storage._sync_directory(path.parent)
    finally:
        stage.unlink(missing_ok=True)


def update_key(catalog, controller_id, public_key, state_id, *, revoke=False):
    """Reconcile only an exact owner-owned entry in the dedicated OpenSSH file."""
    owner_only()
    controller_id, state_id = canonical_id(controller_id), canonical_id(state_id)
    key = node_enrollment.ed25519_public_key(public_key)
    catalog = local_setup._target(catalog)
    root = transfer_storage._directory(jobs.ROOT, private=True)
    path = root / KEYS_FILE
    runtime = node_owner.runtime_for(root)
    node_access._ancestors(runtime, path)
    prefix = command_prefix(catalog, state_id)
    with authorization_lock(root):
        before, entries = read_keys(path, prefix)
        existing = entries.get(controller_id)
        require(existing in (None, key), "A different controller key is already recorded.")
        if revoke:
            changed = existing is not None
            if changed:
                del entries[controller_id]
        else:
            info = jobs._core_node_info(catalog)
            node_access._paths(runtime, catalog, info["node_id"])
            require(info["state_id"] == state_id and info["native_execution_enabled"],
                    "The prepared Core state or native execution policy changed.")
            require(existing is not None or key not in entries.values(),
                    "This key already belongs to another controller.")
            changed = existing is None
            entries[controller_id] = key
        if changed:
            write_keys(path, prefix, before, entries)
    return {"controller_id": controller_id, "state_id": state_id, "authorized_keys_file": str(path),
            "fingerprint": key["fingerprint"], "authorized": not revoke, "changed": changed}


def prepare(profile, catalog, controller_id, public_key):
    """Apply the received owner selection, then prepare the restricted key."""
    owner_only()
    canonical_id(controller_id)
    node_enrollment.ed25519_public_key(public_key)
    result = local_setup.setup(profile, catalog=catalog)
    key = update_key(result["catalog"], controller_id, public_key, result["state_id"])
    return {**result, "ssh_authorization": key}


def public_key_line(path):
    with transfer_storage._open(path) as stream:
        raw = stream.read(8193)
    require(len(raw) <= 8192, "Supply one bounded public Ed25519 key file.")
    value = raw.decode("utf-8").removesuffix("\n").removesuffix("\r")
    node_enrollment.ed25519_public_key(value)
    return value


def join(args, catalog, endpoints, host_key):
    """Apply the local owner's Core invitation and offer the prepared receiver."""
    from ipaddress import ip_address
    import professional
    import professional_handoff as handoff

    release = Path(args.release_dir).resolve()
    require((release / "agent").resolve() == Path(__file__).resolve().parent,
            "Run receiver join from the approved Core release.")
    ticket = handoff.validate_ticket(handoff.decode(sys.stdin.buffer.read(handoff.MAX_BODY + 1)))
    discovery_python = Path(args.discovery_python).absolute()
    state = Path(args.discovery_state).resolve()
    node_id = handoff.join_discovery(ticket, discovery_python, state,
                                     loopback=ip_address(ticket["host"]).is_loopback)
    controller = handoff.request(ticket, "/controller", node_id)
    handoff.fields(controller, {"origin_id", "public_key", "profile", "release", "artifact_sha256"})
    require(controller["profile"] == "full", "The Professional Core invitation must select Full.")
    professional.verify_runtime_artifact(release, controller["artifact_sha256"])
    result = prepare("full", catalog, controller["origin_id"], controller["public_key"])
    receiver = {"state_id": result["state_id"],
                "invitation": node_enrollment.create_invitation(catalog, endpoints, host_key)}
    info = jobs._core_node_info(catalog)
    worker = None

    def exit_on_terminate(_signum, _frame):
        raise SystemExit(128 + signal.SIGTERM)

    original_handler = signal.signal(signal.SIGTERM, exit_on_terminate)
    try:
        if not info["worker"] or not info["worker"]["fresh"]:
            worker = subprocess.Popen([sys.executable, "-I", "-B", str(jobs.ROOT / "jobs.py"), "worker"],
                                      stdin=subprocess.DEVNULL, stdout=sys.stderr)
            deadline = monotonic() + 15
            while True:
                require(worker.poll() is None and monotonic() < deadline, "The prepared Core worker did not start.")
                info = jobs._core_node_info(catalog)
                if info["worker"] and info["worker"]["fresh"]:
                    break
                sleep(.1)
        # Provisioning requires current Discovery presence. Keep the approved
        # node's observation current while the controller qualifies SSH.
        refreshed = subprocess.run([str(discovery_python), "-I", "-B", "-m", "vincula_discovery", "core-profile",
                                    f"--state-dir={state}"], capture_output=True, timeout=15)
        require(refreshed.returncode == 0, "Discovery did not refresh the associated receiver.")
        require(handoff.request(ticket, "/offer", node_id, receiver_offer=receiver) == {"accepted": True},
                "The controller did not accept the receiver offer.")
        print(json.dumps({"ok": True, "status": "offer_submitted", "discovery_node_id": node_id,
                          "receiver_offer": receiver}), flush=True)
        return worker.wait() if worker is not None else 0
    finally:
        try:
            if worker is not None and worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait(timeout=5)
        finally:
            signal.signal(signal.SIGTERM, original_handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "serve", "authorize", "revoke", "join"))
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--controller")
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--profile", choices=("ask", "full"))
    parser.add_argument("--state-id")
    parser.add_argument("--host-key", type=Path)
    parser.add_argument("--endpoint", nargs=3, action="append", metavar=("HOST", "PORT", "NETWORK"))
    parser.add_argument("--discovery-python", type=Path)
    parser.add_argument("--discovery-state", type=Path)
    parser.add_argument("--release-dir", type=Path)
    args = parser.parse_args(argv)
    try:
        owner_only()
        catalog = local_setup._target(args.catalog if args.catalog is not None else nodes.registry_path())
        require(bool(args.host_key) == bool(args.endpoint) and (not args.host_key or args.action != "revoke"),
                "Supply the SSH host key and endpoint together when preparing an invitation.")
        if args.host_key:
            import pwd

            host_key = public_key_line(args.host_key)
            account = pwd.getpwuid(os.getuid()).pw_name
            endpoints = node_enrollment._endpoints([
                {"host": host, "port": int(port), "network": network, "user": account}
                for host, port, network in args.endpoint])
        if args.action == "join":
            require(args.host_key and args.discovery_python and args.discovery_state and args.release_dir
                    and not any((args.controller, args.public_key, args.profile, args.state_id)),
                    "Join reads the owner-approved Core ticket through stdin and uses the installed listener.")
            return join(args, catalog, endpoints, host_key)
        require(args.controller and args.public_key and not any((args.discovery_python, args.discovery_state,
                                                                  args.release_dir)),
                "Select the original controller and its public key for local authorization.")
        public_key = public_key_line(args.public_key)
        if args.action in ("prepare", "serve"):
            require(args.profile is not None and args.state_id is None, "Select a profile for fresh receiver preparation.")
            result = prepare(args.profile, catalog, args.controller, public_key)
        else:
            require(args.state_id is not None and args.profile is None, "Select the original Core state UUID.")
            result = {"ok": True, **update_key(catalog, args.controller, public_key, args.state_id,
                                               revoke=args.action == "revoke")}
        if args.host_key:
            result["receiver_offer"] = {"state_id": result["state_id"],
                                        "invitation": node_enrollment.create_invitation(catalog, endpoints, host_key)}
        print(json.dumps(result, ensure_ascii=False), flush=True)
        if args.action == "serve":
            os.execv(sys.executable, [sys.executable, "-I", "-B", str(jobs.ROOT / "jobs.py"), "worker"])
        return 0
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
