# SPDX-License-Identifier: GPL-3.0-or-later

"""Prepare an independent Linux OpenSSH listener for one authorized relay."""

import argparse
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import node_enrollment
import node_registry
import transfer_storage


def unicast(value):
    if not isinstance(value, str):
        raise ValueError("An SSH relay needs explicit unicast IPv4 endpoints.")
    address = IPv4Address(value)
    if address.is_unspecified or address.is_multicast or int(address) == 0xffffffff:
        raise ValueError("An SSH relay needs explicit unicast IPv4 endpoints.")
    return str(address)


def public_key(path):
    with transfer_storage._open(path) as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("The SSH public key exceeds its limit.")
    return node_enrollment.ed25519_public_key(raw.decode("utf-8").rstrip("\r\n"))


def validated_settings(sshd, config, expected):
    args = [str(sshd), "-f", str(config)]
    subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=8)
    effective = subprocess.check_output([*args, "-T"], text=True, timeout=8)
    settings = {}
    for line in effective.splitlines():
        name, separator, value = line.partition(" ")
        if separator:
            settings.setdefault(name.lower(), []).append(value)
    if any(settings.get(name) != [value] for name, value in expected.items()):
        raise ValueError("OpenSSH did not retain the required relay restrictions.")


def prepare(directory, sshd, public_key_path, *, bind, port, source, target, target_port):
    if os.getuid() == 0:
        raise ValueError("Prepare the relay under its unprivileged service account.")
    user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}", user):
        raise ValueError("Use a literal Linux account for the relay.")
    bind, source, target = map(unicast, (bind, source, target))
    if (type(port) is not int or type(target_port) is not int or
            not 1024 <= port <= 65535 or not 1 <= target_port <= 65535 or (bind, port) == (target, target_port)):
        raise ValueError("Use a dedicated unprivileged relay port and a distinct SSH destination.")
    sshd = node_registry.operator_path(str(sshd)).resolve(strict=True)
    directory = node_registry.operator_path(str(directory))
    transfer_storage._directory(directory.parent, private=True)
    controller = public_key(public_key_path)
    endpoint = f"{target}:{target_port}"
    directory.mkdir(mode=0o700)
    try:
        host_key = directory / "host_ed25519"
        keys = directory / "authorized_keys"
        config = directory / "sshd_config"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)],
                       check=True, capture_output=True, timeout=8)
        with transfer_storage._open(keys, write=True, create=True, private=True) as stream:
            stream.write((f'from="{source}",restrict,port-forwarding,permitopen="{endpoint}" '
                          f'ssh-ed25519 {controller["key"]}\n').encode("ascii"))

        restricted = {
            "port": str(port), "listenaddress": f"{bind}:{port}", "authenticationmethods": "publickey",
            "pubkeyauthentication": "yes", "passwordauthentication": "no",
            "kbdinteractiveauthentication": "no", "permitrootlogin": "no",
            "allowusers": f"{user}@{source}", "maxsessions": "0",
            "allowtcpforwarding": "local", "permitopen": endpoint, "permitlisten": "none",
            "allowagentforwarding": "no", "allowstreamlocalforwarding": "no",
            "x11forwarding": "no", "permittty": "no", "permittunnel": "no",
            "permituserenvironment": "no", "permituserrc": "no",
            "authorizedkeyscommand": "none", "trustedusercakeys": "none",
        }
        open_files = {
            "hostkey": host_key, "authorizedkeysfile": keys, "pidfile": directory / "sshd.pid",
        }
        lines = []
        for name, path in open_files.items():
            literal = str(path).replace("\\", "\\\\")
            lines.append(f'{name} "{literal}"')
        lines += [f"{name} {value}" for name, value in restricted.items()]
        with transfer_storage._open(config, write=True, create=True, private=True) as stream:
            stream.write(("\n".join(lines) + "\n").encode("utf-8"))
        validated_settings(sshd, config, {**restricted, "authorizedkeysfile": str(keys)})
        return {"config": str(config), "sshd": str(sshd),
                "ssh_host_key": public_key(host_key.with_suffix(".pub")), "listening": False}
    except Exception:
        shutil.rmtree(directory)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "sshd"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--public-key", dest="public_key_path", type=Path, required=True)
    for name in ("bind", "source", "target"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("port", "target-port"):
        parser.add_argument(f"--{name}", type=int, required=True)
    result = prepare(**vars(parser.parse_args()))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
