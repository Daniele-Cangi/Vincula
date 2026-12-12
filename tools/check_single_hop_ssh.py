#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Qualify a restricted OpenSSH jump on private, loopback-only listeners."""

import argparse
from contextlib import ExitStack, contextmanager
from getpass import getuser
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))

import node_registry
import node_ssh
import ssh_relay_listener


def listening_ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return tuple(sock.getsockname()[1] for sock in sockets)


def key(path):
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
        check=True,
    )
    return path.with_suffix(".pub").read_text().strip()


@contextmanager
def listener(sshd, folder, name, port, authorized_key, extra):
    host_key = folder / f"{name}-host"
    public_key = key(host_key)
    authorized = folder / f"{name}-authorized"
    authorized.write_text(authorized_key + "\n")
    authorized.chmod(0o600)
    config = folder / f"{name}-sshd"
    config.write_text(
        f"Port {port}\n"
        "ListenAddress 127.0.0.1\n"
        f"HostKey {host_key}\n"
        f"PidFile {folder / (name + '.pid')}\n"
        f"AuthorizedKeysFile {authorized}\n"
        f"AllowUsers {getuser()}\n"
        "AuthenticationMethods publickey\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PermitRootLogin no\n"
        "AllowAgentForwarding no\n"
        "AllowStreamLocalForwarding no\n"
        "X11Forwarding no\n"
        "PermitTTY no\n"
        + extra,
    )
    with running_listener(sshd, config, port):
        yield public_key


@contextmanager
def running_listener(sshd, config, port):
    with config.with_suffix(".log").open("w+") as log:
        with subprocess.Popen(
            [str(sshd), "-D", "-e", "-f", str(config)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        ) as process:
            try:
                deadline = monotonic() + 4
                while process.poll() is None and monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        sleep(0.05)
                else:
                    log.seek(0)
                    raise RuntimeError(f"Listener did not start: {log.read().strip()}")
                yield
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()


def ssh(config, *args):
    return subprocess.run(
        ["ssh", "-F", str(config), *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=7,
    )


def check_core(folder, direct_port, target_port, relay_port, destination_key, relay_key):
    target_id = "00000000-0000-4000-8000-000000000001"
    relay_id = "00000000-0000-4000-8000-000000000002"
    core_id = "00000000-0000-4000-8000-000000000003"
    known = folder / "core_known_hosts"
    known.write_text(f"vincula-{target_id} {destination_key}\nvincula-{relay_id} {relay_key}\n")
    data = {
        "host": "127.0.0.1", "port": direct_port, "bind_address": "127.0.0.2", "user": getuser(),
        "identity_file": str(folder / "destination-client"), "known_hosts_file": str(known),
        "core_state_id": core_id,
        "relay": {
            "node_id": relay_id,
            "ssh": {"host": "127.0.0.1", "port": relay_port, "user": getuser(),
                    "identity_file": str(folder / "relay-client"), "known_hosts_file": str(known)},
            "target": {"host": "127.0.0.1", "port": target_port},
        },
    }
    route = node_registry.ssh_route(data, node_ssh.EMPTY_CONFIG, target_id)
    with TemporaryFile() as output:
        path = node_ssh.run(route, "ssh", ("-nT",), (node_ssh.CORE_RPC_COMMAND,), output, timeout=7)
        output.seek(0)
        if output.read() != b"vincula" or path.kind != "relay" or path.relay_node_id != relay_id:
            raise RuntimeError("The Core transport did not receive the destination reply.")
    route = node_registry.ssh_route({**data, "port": target_port}, node_ssh.EMPTY_CONFIG, target_id)
    with TemporaryFile() as output:
        path = node_ssh.run(route, "ssh", ("-nT",), (node_ssh.CORE_RPC_COMMAND,), output, timeout=7)
        if path.kind != "direct" or path.relay_node_id is not None:
            raise RuntimeError("The Core transport did not return to the reachable direct route.")


def check(sshd, folder):
    destination_port, relay_port, unavailable_port = listening_ports()
    destination_key = key(folder / "destination-client")
    key(folder / "relay-client")
    relay = ssh_relay_listener.prepare(
        folder / "relay", sshd, folder / "relay-client.pub", bind="127.0.0.1",
        port=relay_port, source="127.0.0.1", target="127.0.0.1", target_port=destination_port,
    )
    relay_host_key = f'ssh-ed25519 {relay["ssh_host_key"]["key"]}'
    with (
        listener(sshd, folder, "destination", destination_port, f"restrict {destination_key}",
                 "AllowTcpForwarding no\nForceCommand printf vincula\n") as destination_host_key,
        running_listener(sshd, Path(relay["config"]), relay_port),
    ):
        known = folder / "known_hosts"
        known.write_text(f"relay {relay_host_key}\ndestination {destination_host_key}\n")
        config = folder / "ssh_config"
        config.write_text(
            f"Host *\n    HostName 127.0.0.1\n    User {getuser()}\n"
            f"    UserKnownHostsFile {known}\n    GlobalKnownHostsFile /dev/null\n"
            "    StrictHostKeyChecking yes\n    UpdateHostKeys no\n    BatchMode yes\n"
            "    IdentitiesOnly yes\n    IdentityAgent none\n    ForwardAgent no\n"
            "    ConnectTimeout 2\n"
            f"Host relay\n    Port {relay_port}\n    HostKeyAlias relay\n"
            f"    IdentityFile {folder / 'relay-client'}\n"
            f"Host direct\n    Port {unavailable_port}\n    HostKeyAlias destination\n"
            f"    IdentityFile {folder / 'destination-client'}\n"
            f"Host destination\n    Port {destination_port}\n    HostKeyAlias destination\n"
            f"    IdentityFile {folder / 'destination-client'}\n",
        )
        direct = ssh(config, "destination", "printf vincula")
        if direct.returncode or direct.stdout != "vincula":
            raise RuntimeError(f"The destination could not authenticate directly: {direct.stderr}")
        if ssh(config, "direct", "exit 0").returncode == 0:
            raise RuntimeError("The direct endpoint was expected to be unavailable.")
        forwarded = ssh(config, "-J", "relay", "destination", "printf vincula")
        if forwarded.returncode or forwarded.stdout != "vincula":
            raise RuntimeError(f"The destination could not authenticate through relay: {forwarded.stderr}")
        if ssh(config, "relay", "exit 0").returncode == 0:
            raise RuntimeError("The relay unexpectedly accepted execution.")
        if ssh(config, "-W", f"127.0.0.1:{relay_port}", "relay").returncode == 0:
            raise RuntimeError("The relay unexpectedly accepted an unlisted port.")
        if ssh(config, "-b", "127.0.0.2", "-W", f"127.0.0.1:{destination_port}", "relay").returncode == 0:
            raise RuntimeError("The relay unexpectedly accepted an unauthorized source address.")
        check_core(folder, unavailable_port, destination_port, relay_port, destination_host_key, relay_host_key)
        known.write_text(f"relay {relay_host_key}\ndestination {relay_host_key}\n")
        mismatch = ssh(config, "-J", "relay", "destination", "printf vincula")
        if mismatch.returncode == 0 or mismatch.stdout:
            raise RuntimeError("The connection accepted an incorrect destination host key.")
        known.write_text(f"relay {destination_host_key}\ndestination {destination_host_key}\n")
        mismatch = ssh(config, "-J", "relay", "destination", "printf vincula")
        if mismatch.returncode == 0 or mismatch.stdout:
            raise RuntimeError("The connection accepted an incorrect relay host key.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sshd", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="vincula-ssh-hop-", dir=Path.home()) as folder:
        check(args.sshd.resolve(strict=True), Path(folder))
    print("Restricted SSH jump passed: both host pins, denied relay shell and denied unlisted port.")


if __name__ == "__main__":
    main()
