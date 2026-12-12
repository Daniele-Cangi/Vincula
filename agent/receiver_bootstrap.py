# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Prepare or pair a Core receiver using a locally authorized Ed25519 public key."""

import argparse
from dataclasses import dataclass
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


KEYS_FILE = jobs.node_ssh.KEYS_FILE


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical_id(value):
    require(isinstance(value, str) and str(UUID(value)) == value, "Use a canonical UUID.")
    return value


def owner_only():
    if jobs.WINDOWS:
        _, sid = transfer_storage._windows_account()
        require(sid not in {"S-1-5-18", "S-1-5-19", "S-1-5-20"},
                "Run receiver preparation as the Windows worker owner, rather than a built-in service account.")
        return
    require(sys.platform.startswith("linux") and os.getuid() == os.geteuid() and os.getuid() != 0,
            "Run receiver preparation as the worker account.")


def account_name():
    if jobs.WINDOWS:
        from windows_receiver import account_name as windows_account_name

        return windows_account_name()
    import pwd

    return pwd.getpwuid(os.getuid()).pw_name


def forced_command(catalog, state_id, binding=None, *, binary=True, stream=True, transfer_in_core=False,
                   compact_literals=False):
    if jobs.WINDOWS:
        import windows_receiver

        return windows_receiver.forced_command(catalog, state_id, binding, binary=binary, stream=stream,
                                               transfer_in_core=transfer_in_core, compact_literals=compact_literals)
    arguments = ["/usr/bin/env", "HOME=" + str(Path.home()), sys.executable, "-I", "-B",
                 str(jobs.ROOT / "jobs.py"), "core-stdin", "--catalog", str(catalog), "--state-id", state_id]
    if binding:
        arguments += ["--key-binding", binding]
    return shlex.join(arguments)


def key_entry(catalog, state_id, key, binding, **options):
    command = forced_command(catalog, state_id, binding, **options)
    require(command.isprintable(), "Use worker and catalog paths without control characters.")
    quoted = command.replace('"', '\\"')
    entry = jobs.node_ssh.ManagedKey(f'restrict,command="{quoted}"'.encode("utf-8"), key, binding)
    # A canonical UUID has the same length as the controller marker. The
    # final byte of line() is its separator and is excluded by OpenSSH.
    if (jobs.WINDOWS and not options
            and len(entry.line(state_id)) > jobs.node_ssh.AUTHORIZED_KEY_LINE_LIMIT):
        return key_entry(catalog, state_id, key, binding, compact_literals=True)
    return entry


def _current_entry(catalog, state_id, existing):
    key, binding = existing.key, existing.binding
    current = key_entry(catalog, state_id, key, binding)
    if existing == current:
        return current
    if jobs.WINDOWS:
        for options in ({"compact_literals": False}, {"compact_literals": True},
                        {"transfer_in_core": True}, {"stream": False}, {"binary": False}):
            if existing == key_entry(catalog, state_id, key, binding, **options):
                return current
    return None


def refresh_windows_keys(catalog, release, pin, *, state_id=None):
    """Refresh exact existing entries after the verified Windows worker rollout."""
    import windows_receiver

    owner_only()
    require(jobs.WINDOWS, "Use this receiver refresh on Windows.")
    catalog = local_setup._target(catalog)
    root = transfer_storage._directory(jobs.ROOT, private=True)
    path = root / KEYS_FILE
    if not os.path.lexists(path):
        return {"updated": 0, "retained": 0}
    runtime = node_owner.runtime_for(root)
    node_access._ancestors(runtime, path)
    store = jobs.node_ssh
    with store.locked_managed_keys(root) as path:
        before, entries = store.read_managed_keys(path)
        if not entries:
            return {"updated": 0, "retained": 0}
        info = windows_receiver.observe_installation(catalog, release, pin)
        require(state_id is None or info["state_id"] == state_id, "The original Windows Core state changed.")
        updated, retained = 0, 0
        for controller, existing in entries.items():
            current = _current_entry(catalog, info["state_id"], existing)
            if current is None:
                retained += 1
            elif current != existing:
                entries[controller] = current
                updated += 1
        if updated:
            store.write_managed_keys(path, before, entries)
        return {"updated": updated, "retained": retained}


def update_key(catalog, controller_id, public_key, state_id, *, revoke=False, professional=False):
    """Reconcile only an exact owner-owned entry in the dedicated OpenSSH file."""
    owner_only()
    controller_id, state_id = canonical_id(controller_id), canonical_id(state_id)
    key = node_enrollment.ed25519_public_key(public_key)
    catalog = local_setup._target(catalog)
    root = transfer_storage._directory(jobs.ROOT, private=True)
    path = root / KEYS_FILE
    runtime = node_owner.runtime_for(root)
    node_access._ancestors(runtime, path)
    store = jobs.node_ssh
    with store.locked_managed_keys(root) as path:
        before, entries = store.read_managed_keys(path)
        existing = entries.get(controller_id)
        if existing:
            require(existing.key == key["key"], "A different controller key is already recorded.")
            require(_current_entry(catalog, state_id, existing) is not None,
                    "The SSH authorization is bound to another command or runtime.")
        if revoke:
            changed = existing is not None
            if changed:
                del entries[controller_id]
        else:
            info = jobs._core_node_info(catalog)
            node_access._paths(runtime, catalog, info["node_id"])
            require(info["state_id"] == state_id and info["native_execution_enabled"],
                    "The prepared Core state or native execution policy changed.")
            require(existing is not None or all(entry.key != key["key"] for entry in entries.values()),
                    "This key already belongs to another controller.")
            binding = existing.binding if existing else None
            if professional and binding is None:
                binding = str(uuid4())
            entry = key_entry(catalog, state_id, key["key"], binding)
            changed = existing != entry
            entries[controller_id] = entry
        if changed:
            store.write_managed_keys(path, before, entries)
    return {"controller_id": controller_id, "state_id": state_id, "authorized_keys_file": str(path),
            "fingerprint": key["fingerprint"], "authorized": not revoke, "changed": changed}


def prepare(profile, catalog, controller_id, public_key, *, professional=False):
    """Apply the received owner selection, then prepare the restricted key."""
    owner_only()
    require(not jobs.WINDOWS, "Use installed join with the Windows Core worker.")
    canonical_id(controller_id)
    node_enrollment.ed25519_public_key(public_key)
    result = local_setup.setup(profile, catalog=catalog)
    key = update_key(result["catalog"], controller_id, public_key, result["state_id"], professional=professional)
    return {**result, "ssh_authorization": key}


def public_key_line(path):
    with transfer_storage._open(path) as stream:
        raw = stream.read(8193)
    require(len(raw) <= 8192, "Supply one bounded public Ed25519 key file.")
    value = raw.decode("utf-8").removesuffix("\n").removesuffix("\r")
    node_enrollment.ed25519_public_key(value)
    return value


@dataclass(frozen=True)
class InstalledReceiver:
    catalog: Path
    release: Path
    pin: str
    state_id: str
    discovery_node_id: str | None
    expected_io_capability: dict | None = None


def installed_receiver(catalog=None):
    """Observe the original owner preparation without changing its mode or worker."""
    import professional

    if jobs.WINDOWS:
        import professional_desktop
        import windows_receiver

        catalog = local_setup._target(catalog or nodes.registry_path(desktop=True))
        release = professional_desktop.core_release(Path(__file__).resolve().parents[1])
        pin = professional.manifest_digest(release)
        info = windows_receiver.observe_installation(catalog, release, pin)
        return InstalledReceiver(catalog, release, pin, info["state_id"], None)

    import pwd
    import linux_install as install

    account = pwd.getpwuid(os.getuid())
    home = Path.home()
    root = home / ".local/share/vincula-jobs"
    directory = root.with_name("vincula-install")
    catalog = local_setup._target(home / ".config/vincula/nodes.json")
    intent = install.private_read(directory / install.INTENT, account)
    request = intent["request"]
    require(root == jobs.ROOT and intent.get("format") == install.FORMAT and intent.get("version") == 1
            and request["uid"] == account.pw_uid and request["owner"] == account.pw_name
            and request["home"] == str(home) and request["profile"] == "full",
            "Join requires the existing owner's Full Core installation.")
    original_pin = request["artifact_sha256"]
    require(isinstance(original_pin, str) and professional.DIGEST.fullmatch(original_pin),
            "The original Core installation pin is invalid.")
    original_release = directory / ("release-" + original_pin)
    release = Path(__file__).resolve().parents[1]
    pin = professional.manifest_digest(release)
    manifest = install.release_manifest(release, pin)
    if pin == original_pin and release != original_release:
        install.release_manifest(original_release, original_pin)
    prepared = install.observe_prepared_identity(install.private_read(directory / install.PREPARED_NAME, account),
                                                 root, catalog, request["profile"], account)
    install.verify_prepared_helpers(root, manifest)
    discovery_node_id = request["discovery_node_id"]
    if discovery_node_id is not None:
        canonical_id(discovery_node_id)
    capability = install.core_service.release_io_capability(manifest) if pin != original_pin else None
    return InstalledReceiver(catalog, release, pin, prepared["state_id"], discovery_node_id, capability)


def require_installed_worker(installed):
    info = jobs._core_node_info(installed.catalog)
    require(info["state_id"] == installed.state_id and info["mode"] == "full"
            and info["native_execution_enabled"], "The installed Full Core identity or policy changed.")
    require(info["worker"] and info["worker"]["fresh"], "Start the installed Core worker before joining.")
    if installed.expected_io_capability is not None:
        # A staged release can match the files on disk while an older worker
        # is still alive. Bind a new pairing to the active worker's report.
        with jobs.transaction(read_only=True) as db:
            worker = jobs.copy_io_state.worker_info(db)
        require(worker["fresh"] and worker["state_id"] == installed.state_id
                and worker["generation"] == info["worker"]["generation"]
                and worker["capability"] == installed.expected_io_capability,
                "Activate the verified Core release before joining.")
    return info


def join(args, catalog, endpoints, host_key, *, use_controller_profile=False):
    """Apply the local owner's Core invitation and offer the prepared receiver."""
    import professional_handoff as handoff

    installed = installed_receiver(catalog) if args.installed else None
    if installed:
        catalog, release = installed.catalog, installed.release
        require_installed_worker(installed)
    else:
        release = Path(args.release_dir).resolve()
        require((release / "agent").resolve() == Path(__file__).resolve().parent,
                "Run receiver join from the approved Core release.")
    tickets = handoff.join_tickets(handoff.decode(sys.stdin.buffer.read(handoff.MAX_BODY + 1)))
    if len(tickets) == 1:
        return _join_ticket(args, catalog, endpoints, host_key, installed, release, tickets[0],
                            use_controller_profile=use_controller_profile)
    require(installed and use_controller_profile and installed.discovery_node_id is None,
            "Use the installed Full Core worker and its per-controller profiles for a group ticket.")
    accepted, outcomes = [], []
    for ticket in tickets:
        try:
            _join_ticket(args, catalog, endpoints, host_key, installed, release, ticket,
                         use_controller_profile=True, accepted=accepted)
        except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError):
            outcome = {"status": "unconfirmed"}
        else:
            outcome = accepted[-1][0]
        outcome["controller_id"] = ticket["controller_id"]
        outcomes.append(outcome)
    # Give all controllers their offers before waiting on any presence launcher.
    for result, python, state, loopback in accepted:
        result["discovery_presence"] = handoff.start_presence(python, state, loopback=loopback)
    complete = len(accepted) == len(tickets)
    print(json.dumps({"ok": complete, "status": "group_offer_results",
                      "submitted": len(accepted), "controllers": outcomes}), flush=True)
    return 0 if complete else 1


def _join_ticket(args, catalog, endpoints, host_key, installed, release, ticket, *,
                 use_controller_profile, accepted=None):
    from ipaddress import ip_address
    import professional
    import professional_handoff as handoff

    discovery_python = Path(args.discovery_python).absolute()
    state = Path(args.discovery_state).resolve()
    if installed and use_controller_profile and installed.discovery_node_id is None:
        # Discovery binds each state directory to a single controller.
        # Only the Discovery profile changes; both keys name this Core state.
        profiles = transfer_storage._directory(state / "core-receiver-profiles", create=True, private=True)
        state = transfer_storage._directory(profiles / ticket["controller_id"], create=True, private=True)
    loopback = ip_address(ticket["host"]).is_loopback
    peer = handoff.join_discovery(ticket, discovery_python, state, loopback=loopback)
    node_id = peer.node_id
    require(installed is None or installed.discovery_node_id in (None, node_id),
            "Discovery returned a different identity than the one recorded during installation.")
    if endpoints is None:
        with handoff.pinned_connection(ticket, peer) as connection:
            address = ip_address(connection.sock.getsockname()[0])
        endpoints = node_enrollment._endpoints([{"host": str(address), "port": args.ssh_port or 22,
            "network": "Vincula Core", "user": account_name()}])
    controller = handoff.request(ticket, "/controller", peer)
    handoff.fields(controller, {"origin_id", "public_key", "profile", "release", "artifact_sha256"})
    require(controller["profile"] == "full", "The Professional Core invitation must select Full.")
    if installed:
        require(controller["artifact_sha256"] == installed.pin, "The controller approved a different Core package.")
        require_installed_worker(installed)
        update_key(catalog, controller["origin_id"], controller["public_key"], installed.state_id, professional=True)
        state_id = installed.state_id
    else:
        professional.verify_runtime_artifact(release, controller["artifact_sha256"])
        state_id = prepare("full", catalog, controller["origin_id"], controller["public_key"],
                           professional=True)["state_id"]
    receiver = {"state_id": state_id,
                "invitation": node_enrollment.create_invitation(catalog, endpoints, host_key)}
    worker = None

    def exit_on_terminate(_signum, _frame):
        raise SystemExit(128 + signal.SIGTERM)

    original_handler = signal.signal(signal.SIGTERM, exit_on_terminate)
    try:
        info = require_installed_worker(installed) if installed else jobs._core_node_info(catalog)
        if not (info["worker"] and info["worker"]["fresh"]):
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
                                    f"--state-dir={state}"], capture_output=True, timeout=15,
                                   creationflags=subprocess.CREATE_NO_WINDOW if jobs.WINDOWS else 0)
        require(refreshed.returncode == 0, "Discovery did not refresh the associated receiver.")
        require(handoff.request(ticket, "/offer", peer, receiver_offer=receiver) == {"accepted": True},
                "The controller did not accept the receiver offer.")
        result = {"ok": True, "status": "offer_submitted", "discovery_node_id": node_id,
                  "receiver_offer": receiver}
        if accepted is not None:
            accepted.append((result, discovery_python, state, loopback))
            return 0
        presence = handoff.start_presence(discovery_python, state, loopback=loopback) if installed else "not_requested"
        print(json.dumps({**result, "discovery_presence": presence}), flush=True)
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
    parser.add_argument("--installed", action="store_true", help="Reuse an already installed Full Core worker.")
    parser.add_argument("--ssh-port", type=int, help="Override the default port for the installed listener.")
    args = parser.parse_args(argv)
    use_controller_profile = args.installed and args.discovery_state is None
    try:
        owner_only()
        require(not args.installed or (args.action == "join" and (jobs.WINDOWS or not args.catalog)
                                       and not args.release_dir),
                "Installed join uses an existing Core installation and its approved release.")
        require(not jobs.WINDOWS or args.installed or args.action in ("authorize", "revoke"),
                "Use installed join with the Windows Core worker.")
        require(args.ssh_port is None or (args.installed and not args.endpoint and 1 <= args.ssh_port <= 65535),
                "Select a valid SSH port for the automatically selected installed endpoint.")
        catalog = args.catalog if args.installed else local_setup._target(
            args.catalog or nodes.registry_path(desktop=jobs.WINDOWS))
        endpoints = None
        if args.installed:
            from professional_desktop import discovery_client

            discovery = discovery_client(args.discovery_python, args.discovery_state)
            args.discovery_python, args.discovery_state = discovery.python, discovery.state
            if jobs.WINDOWS and args.host_key is None:
                from windows_receiver import default_host_key

                args.host_key = default_host_key()
            args.host_key = args.host_key or Path("/etc/ssh/ssh_host_ed25519_key.pub")
        else:
            require(bool(args.host_key) == bool(args.endpoint) and (not args.host_key or args.action != "revoke"),
                    "Supply the SSH host key and endpoint together when preparing an invitation.")
        if args.host_key:
            host_key = public_key_line(args.host_key)
            account = account_name()
            if args.endpoint:
                endpoints = node_enrollment._endpoints([
                    {"host": host, "port": int(port), "network": network, "user": account}
                    for host, port, network in args.endpoint])
        if args.action == "join":
            require(args.host_key and args.discovery_python and args.discovery_state and (args.release_dir or args.installed)
                    and not any((args.controller, args.public_key, args.profile, args.state_id)),
                    "Join reads the owner-approved Core ticket through stdin and uses the installed listener.")
            return join(args, catalog, endpoints, host_key, use_controller_profile=use_controller_profile)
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
    except (ValueError, KeyError, TypeError, OSError, ImportError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
