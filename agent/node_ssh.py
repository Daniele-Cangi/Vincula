# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Execute fixed Vincula operations over an operator-configured OpenSSH route."""

import base64
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory, TemporaryFile
from threading import Thread
from time import monotonic
from typing import Literal
from uuid import UUID, uuid4

from transfer_wire import packet_input

WINDOWS = sys.platform == "win32"
EMPTY_CONFIG = "NUL" if WINDOWS else "/dev/null"
PROBE_TIMEOUT = 12
MAX_PIPE_INPUT_BYTES = 512 * 1024
CORE_RPC_COMMAND = "vincula-core-json-v1"
CORE_WITHDRAW_COMMAND = "vincula-core-withdraw-v1"
CORE_TRANSFER_COMMAND = "vincula-core-transfer-v1"
CORE_DESKTOP_COMMAND = "vincula-core-desktop-v1"
KEYS_FILE = "core-authorized-keys"
KEYS_HEADER = b"# Vincula Core SSH authorizations v1\n"
AUTHORIZED_KEY_LINE_LIMIT = 8192
KEYS_LIMIT = 64 * 1024
OPTIONS = (
    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes",
    "-o", "ConnectTimeout=6", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
    "-o", "PreferredAuthentications=publickey", "-o", "NumberOfPasswordPrompts=0",
)


class DiscoveryAuthorizationError(ValueError):
    """The bound Professional route cannot prove current authorization."""


def discovery_authorization(link):
    # Installed worker helpers and legacy routes don't depend on Discovery.
    from professional import Discovery

    try:
        result = Discovery(link.python, link.state_directory).node(link.node_id)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise DiscoveryAuthorizationError("The route's Discovery authorization could not be verified.") from None
    if result["controller_id"] != link.controller_id:
        raise DiscoveryAuthorizationError("The route's Discovery controller no longer matches.")
    return result["node"]["authorization"]


def require_discovery_authorization(link):
    if discovery_authorization(link) != "associated":
        raise DiscoveryAuthorizationError("This Professional node was revoked in Discovery.")


@dataclass(frozen=True)
class ManagedKey:
    command: bytes
    key: str
    binding: str | None

    def line(self, controller):
        suffix = ":" + self.binding if self.binding else ""
        return self.command + f" ssh-ed25519 {self.key} vincula-core:{controller}{suffix}\n".encode("ascii")


def _key_uuid(value):
    if len(value) != 36 or str(UUID(value)) != value:
        raise ValueError("Invalid Core SSH identity.")
    return value


def read_managed_keys(path):
    import transfer_storage

    try:
        with transfer_storage._open(path, private=True) as stream:
            data = stream.read(KEYS_LIMIT + 1)
    except FileNotFoundError:
        return None, {}
    if len(data) > KEYS_LIMIT or not data.startswith(KEYS_HEADER):
        raise ValueError("Invalid managed Core SSH key file.")
    rows, public_keys, bindings = {}, set(), set()
    for line in data[len(KEYS_HEADER):].splitlines(keepends=True):
        command, separator, tail = line.rpartition(b" ssh-ed25519 ")
        if (not separator or not command.startswith(b'restrict,command="') or not command.endswith(b'"')
                or not line.endswith(b"\n") or len(line) >= 8192):
            raise ValueError("Invalid managed Core SSH key entry.")
        key, marker = tail[:-1].decode("ascii").split(" ", 1)
        wire = base64.b64decode(key, validate=True)
        if (len(wire) != 51 or not wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
                or base64.b64encode(wire).decode("ascii") != key):
            raise ValueError("Invalid managed Ed25519 public key.")
        if not marker.startswith("vincula-core:"):
            raise ValueError("Invalid managed Core SSH key marker.")
        controller, colon, binding = marker.removeprefix("vincula-core:").partition(":")
        controller = _key_uuid(controller)
        binding = _key_uuid(binding) if colon else None
        if controller in rows or key in public_keys or binding is not None and binding in bindings:
            raise ValueError("Duplicate managed Core SSH key entry.")
        rows[controller] = ManagedKey(command, key, binding)
        public_keys.add(key)
        bindings.add(binding)
    return data, rows


@contextmanager
def locked_managed_keys(root):
    import node_registry
    import transfer_storage

    path = transfer_storage._directory(root, private=True) / KEYS_FILE
    if WINDOWS:
        with node_registry.registry_guard():
            yield path
        return
    import fcntl

    lock = root / ".core-authorizations.lock"
    with ExitStack() as stack:
        try:
            stream = stack.enter_context(transfer_storage._open(lock, create=True, write=True, private=True))
        except FileExistsError:
            stream = stack.enter_context(transfer_storage._open(lock, write=True, private=True))
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield path


def write_managed_keys(path, original, entries):
    import transfer_storage

    record = KEYS_HEADER + b"".join(entry.line(controller) for controller, entry in sorted(entries.items()))
    if len(record) > KEYS_LIMIT or any(len(line) >= AUTHORIZED_KEY_LINE_LIMIT for line in record.splitlines()):
        raise ValueError("The receiver SSH authorizations exceed the OpenSSH input limits.")
    stage = path.parent / (".core-keys-" + uuid4().hex)
    try:
        with transfer_storage._open(stage, create=True, write=True, private=True) as stream:
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        if original is None:
            transfer_storage.publish_new(stage, path)
        else:
            if read_managed_keys(path)[0] != original:
                raise ValueError("The SSH authorization file changed.")
            os.replace(stage, path)
        transfer_storage._sync_directory(path.parent)
    finally:
        stage.unlink(missing_ok=True)


def withdraw_managed_key(root, controller, binding):
    with locked_managed_keys(root) as path:
        original, entries = read_managed_keys(path)
        current = entries.get(controller)
        if not current or current.binding != binding:
            raise ValueError("This Professional SSH grant is no longer current.")
        del entries[controller]
        write_managed_keys(path, original, entries)


def executable(program):
    if WINDOWS:
        system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        return system / "System32" / "OpenSSH" / (program + ".exe")
    return program


def environment():
    env = os.environ.copy()
    if not WINDOWS or env.get("PROGRAMDATA"):
        return env
    # MCP clients may filter ProgramData, which Windows OpenSSH requires.
    from ctypes import byref, c_ubyte, c_wchar_p, windll
    from uuid import UUID

    folder_id = (c_ubyte * 16).from_buffer_copy(UUID("62ab5d82-fdc1-4dc3-a9dd-070d1d495d97").bytes_le)
    path = c_wchar_p()
    try:
        if windll.shell32.SHGetKnownFolderPath(byref(folder_id), 0, None, byref(path)) != 0:
            raise OSError("Could not locate Windows ProgramData.")
        env["PROGRAMDATA"] = path.value
    finally:
        windll.ole32.CoTaskMemFree(path)
    return env


def require_route(route, program, args):
    if route is None or not route.configured():
        raise ValueError("The registered node has no configured SSH route.")
    if route.core_state_id is not None and (program != "ssh" or tuple(args) not in (
            (CORE_RPC_COMMAND,), (CORE_TRANSFER_COMMAND,), (CORE_DESKTOP_COMMAND,))):
        raise ValueError("This operation needs a transport supported by the fixed Core route.")
    if route.discovery is not None:
        require_discovery_authorization(route.discovery)


@dataclass(frozen=True)
class ConnectionPath:
    kind: Literal["direct", "alternate", "relay"]
    network: str | None
    relay_node_id: str | None = None


def run(route, program, flags, args, stdout, *, timeout, cwd=None, stdin=None, input_bytes=None):
    require_route(route, program, args)
    if stdin is not None and input_bytes is not None:
        raise ValueError("Choose exactly one SSH input source.")
    if route.relay is None:
        _run(route, program, flags, args, stdout, timeout=timeout, cwd=cwd, stdin=stdin,
             input_bytes=input_bytes)
        return ConnectionPath("direct", route.network)
    deadline = monotonic() + timeout
    with select_core_route(route, deadline) as (selected, private_directory):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(program, timeout)
        if cwd is not None and private_directory is not None:
            raise ValueError("An SSH relay uses its own private working directory.")
        _run(selected, program, flags, args, stdout, timeout=remaining,
             cwd=private_directory or cwd, stdin=stdin, input_bytes=input_bytes)
        if private_directory is not None:
            return ConnectionPath("relay", route.relay.connection.network, route.relay.node_id)
        return ConnectionPath("direct" if selected is route else "alternate", selected.network)


def tcp_available(address, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        return False
    source = (address.bind_address, 0) if address.bind_address else None
    try:
        with socket.create_connection((address.host, address.port), min(remaining, 1.0), source):
            return True
    except OSError:
        return False


@contextmanager
def select_core_route(route, deadline):
    # Select before sending the request. A failed SSH authentication or an
    # uncertain reply never replays the operation on another path.
    for candidate in (route, route.alternate):
        if candidate is not None and tcp_available(candidate.address, deadline):
            yield candidate, None
            return
    relay = route.relay
    if not relay.connection.configured():
        raise ValueError("The authorized SSH relay has no local credentials or host pin.")
    alias = f"vincula-hop-{relay.node_id}"
    lines = [f"Host {alias}", f"    HostName {relay.connection.destination}"]
    lines += [f"    {option}" for option in OPTIONS[1::2]]
    for flag, value in zip(relay.connection.options[2::2], relay.connection.options[3::2], strict=True):
        if flag == "-i":
            value = f'IdentityFile="{Path(value).as_posix()}"'
        lines.append(f"    {value}")

    with TemporaryDirectory(prefix="vincula-ssh-relay-") as directory:
        config = Path(directory) / "ssh_config"
        config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        # A local interface bind is meaningful for the direct leg only. The
        # intermediate opens the destination TCP connection on its own network.
        original = route.options[2:-2] if route.address.bind_address else route.options[2:]
        # OpenSSH constructs a child command for ProxyJump. A fixed relative
        # filename avoids putting a temporary path into that command.
        options = ("-F", config.name, "-J", alias, *(
            f"Port={relay.target.port}" if option.startswith("Port=") else option for option in original
        ))
        yield replace(route, destination=relay.target.host, options=options), directory


def _run(route, program, flags, args, stdout, *, timeout, cwd=None, stdin=None, input_bytes=None):
    # Use regular files for Windows OpenSSH, which can leave a captured pipe open.
    with TemporaryFile() as stderr:
        command = [executable(program), *flags, *OPTIONS, *route.options, route.destination, *args]
        options = dict(stdout=stdout, stderr=stderr, cwd=cwd, env=environment(),
                       creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0)
        if WINDOWS and input_bytes is not None and sys.version_info < (3, 14):
            _run_with_timed_pipe(command, input_bytes, timeout, options)
            return
        input_options = {"input": input_bytes} if input_bytes is not None else {
            "stdin": stdin if stdin is not None else subprocess.DEVNULL
        }
        subprocess.run(command, timeout=timeout, check=True, **options, **input_options)


def _run_with_timed_pipe(command, data, timeout, options):
    # Older Windows Python writes to stdin before applying communicate's timeout.
    # Keep the deadline on the SSH process even while its pipe is blocked.
    with subprocess.Popen(command, stdin=subprocess.PIPE, **options) as process:
        errors = []

        def send():
            try:
                with process.stdin as source:
                    source.write(data)
            except BrokenPipeError:
                pass
            except OSError as error:
                errors.append(error)

        writer = Thread(target=send, daemon=True)
        writer.start()
        try:
            code = process.wait(timeout=timeout)
        except BaseException:
            process.kill()
            raise
        finally:
            writer.join()
        if code:
            raise subprocess.CalledProcessError(code, command)
        if errors:
            raise errors[0]


def json_command(route, command, *, input_data=None, output_limit=256 * 1024, timeout=PROBE_TIMEOUT, on_path=None):
    if input_data is not None and (not isinstance(input_data, bytes) or len(input_data) > MAX_PIPE_INPUT_BYTES):
        raise ValueError("SSH input exceeds the bounded journal transport.")
    if type(output_limit) is not int or not 1 <= output_limit <= 1024 * 1024:
        raise ValueError("Invalid SSH JSON output limit.")
    if type(timeout) not in (int, float) or not 0 < timeout <= PROBE_TIMEOUT or not math.isfinite(timeout):
        raise ValueError("SSH JSON timeout must be positive and no longer than the probe budget.")
    with ExitStack() as cleanup:
        output = cleanup.enter_context(TemporaryFile())
        if WINDOWS and input_data is not None:
            # Windows OpenSSH 9.5 can deliver an empty input from the inherited
            # file handle. Pipe bounded JSON requests, including legacy frames.
            path = run(route, "ssh", ("-T",), (command,), output, timeout=timeout, input_bytes=input_data)
        else:
            source = None if input_data is None else cleanup.enter_context(packet_input(input_data, None, WINDOWS))
            flags = ("-T",) if source is not None else ("-nT",)
            path = run(route, "ssh", flags, (command,), output, timeout=timeout, stdin=source)
        output.seek(0)
        raw = output.read(output_limit + 1)
        if len(raw) > output_limit:
            raise ValueError("SSH JSON response exceeds its limit.")
        result = json.loads(raw)
        if on_path is not None:
            on_path(path)
        return result


def bound_core_request(route, request):
    if route.core_state_id is not None and request["action"] != "node-info":
        return {**request, "expected_core_state_id": route.core_state_id}
    return request


def core_json(route, request, *, output_limit=256 * 1024, on_path=None):
    import wire_framing

    request = bound_core_request(route, request)
    raw = json.dumps(request, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    packet = wire_framing.pack(raw, wire_framing.MAX_WIRE_BYTES)
    options = {"on_path": on_path} if on_path is not None else {}
    return json_command(route, CORE_RPC_COMMAND, input_data=packet, output_limit=output_limit, **options)


def core_node_info(route, node_id, family, *, on_path=None):
    observed = []
    opts = {"on_path": observed.append} if on_path is not None else {}
    reply = core_json(route, {"action": "node-info"}, output_limit=4096, **opts)
    if not isinstance(reply, dict) or set(reply) != {"result"} or not isinstance(reply["result"], dict):
        raise ValueError("The destination did not return Core node information.")
    info = reply["result"]
    if (type(info.get("protocol_version")) is not int or info["protocol_version"] != 1
            or info.get("node_id") != node_id or info.get("os_family") != family
            or info.get("state_id") != route.core_state_id):
        raise ValueError("The destination Core identity or protocol differs.")
    if on_path is not None and observed:
        on_path(observed[0])
    return info


def withdraw_core_route(route, node_id, controller):
    """Deliver only a key withdrawal for an already-revoked Professional route."""
    import wire_framing

    if route is None or route.discovery is None or not route.configured():
        raise ValueError("Select a configured Professional Core route.")
    if discovery_authorization(route.discovery) != "revoked":
        raise ValueError("Withdraw requires a revoked Discovery association.")
    request = {"node_id": node_id, "controller_id": controller, "state_id": route.core_state_id}
    packet = wire_framing.pack(json.dumps(request).encode("ascii"), 4096)
    with packet_input(packet, None, WINDOWS) as source, TemporaryFile() as output:
        _run(route, "ssh", ("-T",), (CORE_WITHDRAW_COMMAND,), output, timeout=PROBE_TIMEOUT, stdin=source)
        output.seek(0)
        raw = output.read(4097)
    receipt = {"result": {**request, "withdrawn": True}}
    if len(raw) > 4096 or json.loads(raw) != receipt:
        raise ValueError("The receiver did not confirm withdrawal of this Core SSH key.")
    return receipt["result"]


def copy(route, command, directory):
    with ExitStack() as cleanup:
        with NamedTemporaryFile(delete=False) as batch:
            path = Path(batch.name)
            cleanup.callback(path.unlink, missing_ok=True)
            batch.write((command + "\n").encode("utf-8"))
        run(route, "sftp", ("-q", "-b", path), (), subprocess.DEVNULL, cwd=directory, timeout=90)
