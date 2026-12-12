#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Qualify a restricted OpenSSH jump on private, loopback-only listeners."""

import argparse
from contextlib import ExitStack, contextmanager
from getpass import getuser
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep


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
    with (folder / f"{name}-log").open("w+") as log:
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
                    raise RuntimeError(f"{name} listener did not start: {log.read().strip()}")
                yield public_key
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


def check(sshd, folder):
    destination_port, relay_port, unavailable_port = listening_ports()
    destination_key = key(folder / "destination-client")
    relay_key = key(folder / "relay-client")
    with (
        listener(sshd, folder, "destination", destination_port, f"restrict {destination_key}",
                 "AllowTcpForwarding no\n") as destination_host_key,
        listener(sshd, folder, "relay", relay_port, f"restrict,port-forwarding {relay_key}",
                 f"MaxSessions 0\nAllowTcpForwarding local\nPermitOpen 127.0.0.1:{destination_port}\n")
        as relay_host_key,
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
