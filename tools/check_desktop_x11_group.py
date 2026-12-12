# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run four isolated X11 displays with three managed Deskflow clients."""

import argparse
from contextlib import ExitStack
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
from shutil import which
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))
from desktop_backend import GroupManifest, Screen, verify_artifact_manifest
from desktop_deskflow import LocalPaths, NetworkProfile, compile_profile
from desktop_managed import ManagedEngine, artifact_approval, runtime_environment


def poll(predicate, *, timeout=10, failure="Timed out"):
    until = monotonic() + timeout
    while monotonic() < until:
        try:
            found = predicate()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            found = None
        if found:
            return found
        sleep(.1)
    raise RuntimeError(failure)


def terminate(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def start_display(session, stack, label, env, xvfb):
    auth_file = session / (label + ".auth")
    auth_file.touch(mode=0o600)
    log = stack.enter_context((session / (label + "-xvfb.log")).open("wb"))
    for number in range(120, 200):
        display = f":{number}"
        if Path(f"/tmp/.X11-unix/X{number}").exists() or Path(f"/tmp/.X{number}-lock").exists():
            continue
        subprocess.run(["xauth", "-f", str(auth_file), "add", display, ".", secrets.token_hex(16)],
                       env=env, check=True, capture_output=True)
        display_env = dict(env, DISPLAY=display, XAUTHORITY=str(auth_file), XDG_SESSION_TYPE="x11")
        child = subprocess.Popen([str(xvfb), display, "-screen", "0", "640x480x24",
                                  "-nolisten", "tcp", "-auth", str(auth_file)], stdout=log, stderr=log,
                                 env=display_env)
        stack.callback(terminate, child)
        poll(lambda: subprocess.run(["xset", "q"], env=display_env, capture_output=True, timeout=1).returncode == 0,
             failure=f"{label} X server did not start")
        return display_env
    raise RuntimeError("No unused isolated display number")


def cli(env, *args, timeout=4):
    return subprocess.run(args, env=env, capture_output=True, timeout=timeout, check=True).stdout


def relative_motion(env, x, y):
    with patch.dict(os.environ, env, clear=True):
        xlib = ctypes.CDLL("libX11.so.6")
        xtest = ctypes.CDLL("libXtst.so.6")
        xlib.XOpenDisplay.argtypes = [ctypes.c_char_p]
        xlib.XOpenDisplay.restype = ctypes.c_void_p
        xlib.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        xlib.XCloseDisplay.argtypes = [ctypes.c_void_p]
        xtest.XTestFakeRelativeMotionEvent.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
        connection = xlib.XOpenDisplay(env["DISPLAY"].encode("ascii"))
        if not connection:
            raise RuntimeError("The isolated X display could not be opened.")
        try:
            if not xtest.XTestFakeRelativeMotionEvent(connection, x, y, 0):
                raise RuntimeError("The isolated display rejected the pointer event.")
            xlib.XSync(connection, 0)
        finally:
            xlib.XCloseDisplay(connection)


def read_clip(env):
    return cli(env, "xclip", "-selection", "clipboard", "-out", timeout=1)


def write_clip(env, data, stack):
    owner = subprocess.Popen(["xclip", "-selection", "clipboard", "-in", "-quiet"],
                             env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stack.callback(terminate, owner)
    owner.stdin.write(data)
    owner.stdin.close()
    poll(lambda: read_clip(env) == data, failure="The isolated source clipboard did not accept the test text.")


def check_input(envs, ids, primary_log, directory, xd):
    def switch(origin, target, x, y):
        offset = primary_log.stat().st_size
        relative_motion(envs["primary"], x, y)
        expected = f'from "vincula-{ids[origin]}" to "vincula-{ids[target]}"'.encode()

        def observed():
            with primary_log.open("rb") as stream:
                stream.seek(offset)
                return expected in stream.read()

        poll(observed, failure=f"Pointer did not cross from {origin} to {target}.")

    with ExitStack() as stack:
        event_path = directory / "new-events"
        stream = stack.enter_context(event_path.open("wb"))
        events = subprocess.Popen(["xev", "-geometry", "640x480+0+0", "-event", "keyboard", "-event", "button"],
                                  env=envs["new"], stdout=stream, stderr=stream)
        stack.callback(terminate, events)
        window = poll(lambda: xd(envs["new"], "search", "--name", "Event Tester").strip())
        xd(envs["new"], "windowfocus", window.decode("ascii"))
        xd(envs["primary"], "mousemove", "240", "240")
        switch("primary", "new", 0, 248)
        relative_motion(envs["primary"], 0, 150)
        xd(envs["primary"], "key", "x")
        xd(envs["primary"], "click", "1")
        xd(envs["primary"], "click", "4")
        poll(lambda: "XLookupString gives 1 bytes" in event_path.read_text(errors="replace"),
             failure="Key did not reach the fourth display")
        poll(lambda: all(button in event_path.read_text(errors="replace") for button in ("button 1,", "button 4,")),
             failure="Click or scroll did not reach the fourth display")

        fourth_text = ("vincula-fourth-" + secrets.token_hex(8)).encode("ascii")
        write_clip(envs["new"], fourth_text, stack)
        switch("new", "primary", 0, -500)
        poll(lambda: read_clip(envs["primary"]) == fourth_text,
             failure="Clipboard did not reach the primary from the fourth display")
        xd(envs["primary"], "mousemove", "240", "240")
        switch("primary", "right", 450, 0)
        poll(lambda: read_clip(envs["right"]) == fourth_text,
             failure="Clipboard did not reach the right display from the fourth display")
        switch("right", "primary", -500, 0)

        primary_text = ("vincula-primary-" + secrets.token_hex(8)).encode("ascii")
        write_clip(envs["primary"], primary_text, stack)
        xd(envs["primary"], "mousemove", "240", "240")
        switch("primary", "new", 0, 248)
        poll(lambda: read_clip(envs["new"]) == primary_text,
             failure="Clipboard did not reach the fourth display from the primary")
        switch("new", "primary", 0, -500)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True, help="Approved engine directory containing files/.")
    parser.add_argument("--manifest-sha256", required=True, help="Approved manifest digest from the installation.")
    parser.add_argument("--approval-directory", type=Path,
                        default=Path.home() / ".local/share/vincula-desktop/engines/approved")
    parser.add_argument("--x-tools-root", type=Path, help="Optional root containing extracted Xvfb/xdotool packages.")
    parser.add_argument("--hold-seconds", type=int, default=0, help="Continue checking ready clients after input tests.")
    parser.add_argument("--stop-primary", action="store_true", help="Terminate the isolated primary and verify client exit.")
    args = parser.parse_args()
    if not sys.platform.startswith("linux") or not 0 <= args.hold_seconds <= 3600:
        parser.error("Use Linux and a hold time from 0 to 3600 seconds.")
    artifact = args.artifact.resolve(strict=True)
    artifact_root = artifact / "files"
    approval = args.approval_directory.resolve(strict=True)
    manifest = (artifact / "artifact-manifest.json").read_bytes()
    verified = verify_artifact_manifest(manifest, approved_sha256=args.manifest_sha256)
    engine = artifact_root / verified.manifest.engine_file
    pin = dict(verified.manifest.files)[verified.manifest.engine_file]
    with patch.dict(os.environ, {"VINCULA_DESKTOP_ARTIFACT_ROOT": str(approval)}):
        approved = artifact_approval(pin, engine)
    if approved["artifact_manifest_sha256"] != args.manifest_sha256:
        raise ValueError("The locally approved artifact manifest differs from the requested digest.")
    if hashlib.sha256(engine.read_bytes()).hexdigest() != pin:
        raise ValueError("The installed engine differs from the approved manifest.")
    tools = args.x_tools_root.resolve(strict=True) if args.x_tools_root else None
    xvfb = str(tools / "usr/bin/Xvfb") if tools else which("Xvfb")
    xdotool = str(tools / "usr/bin/xdotool") if tools else which("xdotool")
    if not xvfb or not xdotool:
        parser.error("Install Xvfb and xdotool or supply an extracted package root.")

    def xd(env, *arguments):
        local = dict(env)
        if tools:
            local["LD_LIBRARY_PATH"] = str(tools / "usr/lib/x86_64-linux-gnu")
        return cli(local, xdotool, *arguments)

    with TemporaryDirectory(prefix="vincula-deskflow-x11-") as temporary, ExitStack() as stack:
        directory = Path(temporary)
        session = str(uuid4())
        common_env = dict(os.environ, HOME=temporary, XDG_CONFIG_HOME=temporary, XDG_DATA_HOME=temporary,
                          XDG_STATE_HOME=temporary, XDG_CACHE_HOME=temporary, XDG_RUNTIME_DIR=temporary,
                          VINCULA_DESKTOP_ARTIFACT_ROOT=str(approval))
        for key in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
            common_env.pop(key, None)
        labels = ("primary", "left", "right", "new")
        envs = {label: start_display(directory, stack, label, common_env, xvfb) for label in labels}
        primary_xevents = stack.enter_context((directory / "primary-events").open("wb"))
        observer = subprocess.Popen(["xev", "-root", "-event", "mouse"], env=envs["primary"],
                                    stdout=primary_xevents, stderr=primary_xevents)
        stack.callback(terminate, observer)
        poll(lambda: "640x480" in cli(envs["primary"], "xdpyinfo").decode(errors="replace"))
        sleep(.2)
        ids = {label: str(uuid4()) for label in labels}
        profiles = {label: directory / label for label in labels}
        pins = {}
        for label, profile in profiles.items():
            profile.mkdir(mode=0o700)
            report = json.loads(cli(runtime_environment(envs[label]), str(engine), "--vincula-provision",
                                    str(profile), "--vincula-session", session, "--vincula-node", ids[label]))
            pins[ids[label]] = report["fingerprint_sha256"]
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        layout = ((0, 0), (-1, 0), (1, 0), (0, 1))
        screens = tuple(Screen(ids[label], *pos) for label, pos in zip(labels, layout))
        group = GroupManifest(session, ids["primary"], screens, True, tuple(pins.items()),
                              tuple((node, "a" * 64) for node in ids.values()))
        watchers, outcomes = {}, {}
        logs = {label: directory / (label + "-engine.log") for label in labels}
        for label, profile in profiles.items():
            paths = LocalPaths("linux", str(artifact_root), str(profile), str(profile / "tls/identity.pem"))
            network = NetworkProfile("127.0.0.1", port, None if label == "primary" else "127.0.0.1")
            prepared = compile_profile(group, ids[label], verified, paths, network)
            for name, value in prepared.files:
                if name == "Deskflow.conf":
                    value = value.replace("toFile=false", "toFile=false\nlevel=Debug")
                path = profile / name
                with path.open("x", encoding="utf-8") as file:
                    os.chmod(path, 0o600)
                    file.write(value)
            log = stack.enter_context(logs[label].open("wb"))
            if label == "primary":
                # Use the same native transport/profile generator with a lab X11
                # primary. This engine requires Windows for managed primary mode.
                primary = subprocess.Popen([*prepared.argv, "--new-instance"], env=runtime_environment(envs[label]),
                                           stdout=log, stderr=log, cwd=profile)
                stack.callback(terminate, primary)
                def bound():
                    if primary.poll() is not None:
                        raise RuntimeError(logs[label].read_text(errors="replace")[-5000:])
                    return "started server, waiting for clients" in logs[label].read_text(errors="replace")
                poll(bound, failure="Primary did not bind its loopback port")
            else:
                managed = {"group": group.to_document(), "node_id": ids[label],
                           "settings_file": str(profile / "Deskflow.conf"), "state_file": str(profile / "state.conf"),
                           "binary_sha256": pin, "owner_consent": True}
                control = ManagedEngine(managed, prepared.argv, cwd=profile, log=log)
                with patch.dict(os.environ, envs[label], clear=True):
                    proc = control.start()
                stack.callback(terminate, proc)
                stack.callback(control.close)
                watchers[label] = control
        try:
            for label, control in watchers.items():
                def observed():
                    observation = control.report()
                    if observation["failure"]:
                        raise RuntimeError(f"{label}: {observation}")
                    return observation["ready"]
                outcomes[label] = poll(observed, failure=f"{label}: {control.report()}")
            print(json.dumps({"managed_clients": outcomes}), flush=True)
            check_input(envs, ids, logs["primary"], directory, xd)
            started = monotonic()
            while monotonic() - started < args.hold_seconds:
                reports = {label: control.report() for label, control in watchers.items()}
                if not all(report["ready"] for report in reports.values()):
                    raise RuntimeError(f"A managed client lost readiness: {reports}")
                sleep(min(1, args.hold_seconds))
            elapsed = round(monotonic() - started, 2)
            if args.hold_seconds:
                check_input(envs, ids, logs["primary"], directory, xd)
            if args.stop_primary:
                terminate(primary)
                observed = {}
                for label, control in watchers.items():
                    failure = poll(lambda: control.report()["failure"], failure=f"{label} did not detect the loss")
                    if failure not in {"engine_channel_failed", "engine_peer_unavailable:" + ids["primary"]}:
                        raise RuntimeError(f"{label} reported an unexpected failure: {failure}")
                    control.process.wait(timeout=5)
                    observed[label] = failure.split(":", 1)[0]
                print(json.dumps({"stopped": "isolated_primary", "clients": observed}), flush=True)
            for label, control in watchers.items():
                control.close()
                control.process.wait(timeout=4)
            print(json.dumps({"artifact_sha256": args.manifest_sha256, "managed_clients": len(watchers),
                              "pointer_crossed": True, "key_received": True, "click_received": True,
                              "scroll_received": True, "clipboard_both_directions": True,
                              "clipboard_between_clients": True, "held_ready_seconds": elapsed,
                              "managed_clients_stopped": True}), flush=True)
        except BaseException:
            print((directory / "primary-events").read_text(errors="replace")[-1700:], file=sys.stderr)
            for label, path in logs.items():
                print(f"{label}: {path.read_text(errors='replace')[-3500:]}", file=sys.stderr)
            raise


if __name__ == "__main__":
    main()
