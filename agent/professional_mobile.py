# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Operate one explicitly associated Android node from a dedicated Core profile."""

import argparse
from contextlib import contextmanager
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from queue import Empty, Queue
import signal
import subprocess
import sys
from threading import Thread
import time
from uuid import uuid4

from professional import Discovery, identity, require

PROFILE_MARK = ".vincula-professional-mobile"


def paths(profile, create=False):
    profile = profile.resolve()
    require(not profile.exists() or profile.is_dir(), "Use a dedicated package profile directory.")
    if create and not (profile / PROFILE_MARK).is_file():
        profile.mkdir(parents=True, exist_ok=True)
        require(not any(profile.iterdir()), "Select a new empty directory for the Mobile package profile.")
        (profile / PROFILE_MARK).touch(exist_ok=False)
    return profile / "discovery", profile / "mobile"


def select_interface(client, name):
    links = []
    for row in client.call("interfaces")["interfaces"]:
        address = IPv4Address(row["address"])
        if not (address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast):
            links.append((row["name"], address))
    matches = [link for link in links if name is None or link[0] == name]
    allowed = ", ".join(sorted({link[0] for link in links})) or "none"
    require(len(matches) == 1, f"Select one authorized interface with --interface. Interfaces: {allowed}")
    return matches[0]


def associated(client, node):
    value = client.node(identity(node))["node"]
    require(value["authorization"] == "associated", "Mobile node is no longer authorized by Discovery.")
    return value


@contextmanager
def exclusive_session(profile):
    with (profile / "session.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise ValueError("A Mobile session is already running for this profile.") from error
        yield


@contextmanager
def discovery_controller(client, interface, duration):
    args = [str(client.python), "-I", "-u", "-m", "vincula_discovery", "run", "--role", "controller",
            "--port", "0", f"--duration={duration}", f"--interface={interface}",
            f"--state-dir={client.state}"]
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        ready = Queue(maxsize=1)

        def first_line():
            try:
                ready.put(json.loads(process.stdout.readline(8192)))
            except (OSError, ValueError):
                ready.put(None)

        reader = Thread(target=first_line, daemon=True)
        reader.start()
        try:
            try:
                response = ready.get(timeout=15)
            except Empty:
                response = None
            require(isinstance(response, dict) and response.get("status") == "listening",
                    "The isolated Discovery controller did not start.")
            yield response
        finally:
            if process.poll() is None:
                if os.name == "posix":
                    process.send_signal(signal.SIGINT)
                else:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            reader.join(timeout=1)


def mobile_node(client, mobile, node):
    from core_mobile_adapter import MobileNode
    from mobile_jobs import Jobs

    associated(client, node)
    database = mobile / "mobile-jobs.sqlite3"
    require(database.is_file(), "Start a Mobile session in this profile first.")
    return MobileNode(Jobs(database), client.state, node)


def mobile_session(client, mobile, interface, seconds, node=None):
    from mobile_jobs import Jobs
    from mobile_work import serve
    from professional_pair_window import show
    from vincula_discovery.credential import private_state

    require(1 <= seconds <= 3600, "Session duration must be between 1 and 3600 seconds.")
    name, address = select_interface(client, interface)
    private_state(mobile)
    deadline = time.monotonic() + seconds
    with discovery_controller(client, name, seconds):
        node = node or show(client)
        if node is None:
            return
        authorization = associated(client, node)
        print(json.dumps({"state": "associated", "node_id": node, "presence": authorization["presence"]}),
              flush=True)
        remaining = deadline - time.monotonic()
        require(remaining > 0, "The session expired while waiting for the phone.")
        serve(Jobs(mobile / "mobile-jobs.sqlite3"), mobile, client.state, address, 0, node, remaining)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True, help="Dedicated Vincula package state.")
    commands = parser.add_subparsers(dest="action", required=True)
    session = commands.add_parser("session")
    session.add_argument("--interface", help="Name of the authorized local network interface.")
    session.add_argument("--seconds", type=int, default=900)
    session.add_argument("--node", type=identity, help="Reuse an associated telephone UUID.")
    commands.add_parser("interfaces")
    for action in ("describe", "submit", "read", "cancel", "mcp"):
        command = commands.add_parser(action)
        command.add_argument("--node", type=identity, required=True)
        if action in ("read", "cancel"):
            command.add_argument("--job", type=identity, required=True)
        if action == "submit":
            command.add_argument("--job", type=identity, default=None)
            command.add_argument("--capability", required=True)
            command.add_argument("--expires-at", type=int, help="Unix time. Reuse for the same job UUID.")
    args = parser.parse_args(argv)
    try:
        profile, mobile = paths(args.profile, create=args.action == "session")
        client = Discovery(sys.executable, profile)
        if args.action == "session":
            with exclusive_session(profile.parent):
                mobile_session(client, mobile, args.interface, args.seconds, args.node)
            return 0
        if args.action == "interfaces":
            result = client.call("interfaces")
        else:
            require((profile.parent / PROFILE_MARK).is_file(), "Select the dedicated Mobile package profile.")
            node = mobile_node(client, mobile, args.node)
            if args.action == "describe":
                result = {"discovery": associated(client, args.node), "mobile": node.descriptor()}
            elif args.action == "mcp":
                from mobile_scheduler_mcp import make_server

                make_server(node).run(transport="stdio")
                return 0
            elif args.action == "submit":
                identifier = args.job or str(uuid4())
                require(args.expires_at is not None or args.job is None,
                        "Specify the original expiry when submitting an explicit job UUID.")
                result = node.submit(identifier, args.capability,
                                     args.expires_at if args.expires_at is not None else int(time.time()) + 90)
            else:
                result = getattr(node, args.action)(args.job)
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except KeyboardInterrupt:
        return 130
    except (ImportError, OSError, ValueError, KeyError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
