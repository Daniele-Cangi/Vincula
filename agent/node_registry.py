# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read the operator's node identities and SSH routes. MCP callers only supply node IDs."""

from dataclasses import dataclass
from contextlib import contextmanager
from functools import lru_cache, wraps
from ipaddress import IPv4Address, ip_address
import json
from pathlib import Path
import re
import sys
from uuid import UUID

SELECTOR_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,63}$"
MAX_NODES = 64
MAX_SERVICE_DOCUMENT_BYTES = 1024 * 1024
SELECTOR = re.compile(SELECTOR_PATTERN)
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}")
ACCOUNT = re.compile(r"[A-Za-z0-9_.\\@-]{1,120}")


@lru_cache(maxsize=1)
def _windows_registry_identity():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [wintypes.LPVOID]
    kernel.LocalFree.restype = wintypes.LPVOID
    security.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    security.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    security.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    token = wintypes.HANDLE()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        security.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        data = ctypes.create_string_buffer(size.value)
        if not security.GetTokenInformation(token, 1, data, size.value, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = ctypes.cast(data, ctypes.POINTER(wintypes.LPVOID))[0]
        text = wintypes.LPWSTR()
        if not security.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return text.value
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)


@contextmanager
def registry_guard():
    """Serialize Windows registry access across processes, threads and sessions."""
    if sys.platform != "win32":
        yield
        return
    import ctypes
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", wintypes.LPVOID), ("inherit", wintypes.BOOL)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.CreateMutexExW.argtypes = [ctypes.POINTER(SecurityAttributes), wintypes.LPCWSTR,
                                    wintypes.DWORD, wintypes.DWORD]
    kernel.CreateMutexExW.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.ReleaseMutex.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [wintypes.LPVOID]
    kernel.LocalFree.restype = wintypes.LPVOID
    security.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.DWORD)]
    sid = _windows_registry_identity()
    # Same-account GUI and SSH tokens can have different integrity levels.
    sddl = f"D:P(A;;0x00100001;;;{sid})(A;;0x00100001;;;SY)S:(ML;;NW;;;ME)"
    descriptor = wintypes.LPVOID()
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        mutex = kernel.CreateMutexExW(ctypes.byref(attributes), "Global\\Vincula.NodeRegistry.v1." + sid,
                                     0, 0x00100001)  # SYNCHRONIZE | MUTEX_MODIFY_STATE
        if not mutex:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.LocalFree(descriptor)
    acquired = False
    try:
        result = kernel.WaitForSingleObject(mutex, 10000)
        if result == 0x102:
            raise TimeoutError("The node registry is busy.")
        if result not in (0, 0x80):  # WAIT_OBJECT_0 or WAIT_ABANDONED; publication is atomic.
            raise ctypes.WinError(ctypes.get_last_error())
        acquired = True
        yield
    finally:
        try:
            if acquired and not kernel.ReleaseMutex(mutex):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(mutex)


def synchronized(operation):
    @wraps(operation)
    def guarded(*args, **kwargs):
        with registry_guard():
            return operation(*args, **kwargs)
    return guarded


@dataclass(frozen=True)
class DiscoveryLink:
    controller_id: str
    node_id: str
    python: Path
    state_directory: Path


@dataclass(frozen=True)
class SSHAddress:
    host: str
    port: int
    bind_address: str | None = None


@dataclass(frozen=True)
class SSHRelay:
    node_id: str
    connection: "Route"
    target: SSHAddress


@dataclass(frozen=True)
class Route:
    destination: str
    options: tuple[str, ...]
    required_files: tuple[Path, ...] = ()
    network: str | None = None
    core_state_id: str | None = None
    discovery: DiscoveryLink | None = None
    address: SSHAddress | None = None
    alternate: "Route | None" = None
    relay: SSHRelay | None = None

    def configured(self):
        return all(path.is_file() for path in self.required_files)


@dataclass(frozen=True)
class Node:
    node_id: str
    label: str
    family: str
    aliases: tuple[str, ...] = ()
    route: Route | None = None


@dataclass(frozen=True)
class DesktopMember:
    node_id: str
    x: int
    y: int


@dataclass(frozen=True)
class Desktop:
    primary: str
    members: tuple[DesktopMember, ...]
    clipboard: bool


class Registry:
    def __init__(self, local_id, nodes):
        self.local_id = local_id
        self.nodes = tuple(nodes)
        self.desktop = None
        self.selectors = {}
        for node in self.nodes:
            for selector in (node.node_id, *node.aliases):
                if not SELECTOR.fullmatch(selector) or selector in self.selectors:
                    raise ValueError(f"Duplicate or invalid node selector: {selector!r}.")
                self.selectors[selector] = node
        local = self.get(local_id)
        if local.node_id != local_id or local.route is not None:
            raise ValueError("The local node must use its canonical ID and have no SSH route.")

    def get(self, selector):
        try:
            return self.selectors[selector]
        except (KeyError, TypeError):
            raise ValueError(f"Unknown registered node: {selector}.") from None


def operator_path(value):
    if not isinstance(value, str) or any(c in value for c in ('"', '\x00', '\r', '\n', '%', '$', '~')):
        raise ValueError("Specify literal absolute paths for SSH identity and known hosts.")
    path = Path(value)
    if not path.is_absolute():
        raise ValueError("SSH identity and known hosts paths must be absolute.")
    return path


def host_address(host):
    if isinstance(host, str):
        try:
            return str(ip_address(host))
        except ValueError:
            if HOST.fullmatch(host):
                return host
    raise ValueError("Specify an IP address or DNS hostname for the SSH route.")


def identity_agent_options(value, identity):
    if sys.platform != "linux":
        raise ValueError("Explicit identity_agent routes currently require a Linux controller.")
    agent = operator_path(value)
    if any(ord(c) < 32 or ord(c) == 127 for c in str(agent) + str(identity)) or identity.suffix != ".pub":
        raise ValueError("An explicit SSH agent requires a literal socket path and a .pub identity file.")
    quoted_agent = str(agent).replace("\\", "\\\\")
    return ("-o", f'IdentityAgent="{quoted_agent}"')


def discovery_link(data):
    if not isinstance(data, dict) or data.keys() != {"controller_id", "node_id", "python", "state_directory"}:
        raise ValueError("Invalid Professional Discovery binding.")
    for name in ("controller_id", "node_id"):
        value = data[name]
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError("Use canonical UUIDs for the Professional Discovery binding.")
        identifier = UUID(value)
        if str(identifier) != value or identifier.version != 4:
            raise ValueError("Use canonical UUIDs for the Professional Discovery binding.")
    return DiscoveryLink(data["controller_id"], data["node_id"],
                         operator_path(data["python"]), operator_path(data["state_directory"]))


ENDPOINT_FIELDS = {"host", "port", "bind_address", "network"}


def alternate_ssh(data):
    """Use the alternate endpoint with exactly the same SSH and Core identity."""
    shared = {field: value for field, value in data.items() if field not in ENDPOINT_FIELDS | {"alternate"}}
    previous = {field: value for field, value in data.items() if field in ENDPOINT_FIELDS}
    return {**shared, **data["alternate"], "alternate": previous}


def ssh_route(data, empty_config, node_id):
    if not isinstance(data, dict) or data.keys() - {
        "host", "user", "port", "identity_file", "identity_agent", "known_hosts_file", "bind_address", "network",
        "core_state_id", "discovery", "alternate", "relay",
    }:
        raise ValueError("Invalid SSH route fields.")
    alternate_route = None
    if "alternate" in data:
        alternate = data["alternate"]
        if ("discovery" in data or not isinstance(alternate, dict) or alternate.keys() - ENDPOINT_FIELDS
                or not {"host", "network"} <= alternate.keys() or not isinstance(data.get("network"), str)
                or not isinstance(alternate["network"], str) or not data["network"] or not alternate["network"]
                or alternate["network"].strip().casefold() == data["network"].strip().casefold()):
            raise ValueError("An alternate SSH endpoint requires a different explicitly named network and the same trust.")
        candidate = alternate_ssh(data)
        alternate_route = ssh_route({key: value for key, value in candidate.items()
                                     if key not in {"alternate", "relay"}}, empty_config, node_id)
    host = host_address(data.get("host"))
    user, port = data.get("user"), data.get("port", 22)
    if not isinstance(user, str) or not ACCOUNT.fullmatch(user) or user.startswith("-"):
        raise ValueError("Specify a valid SSH account.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("The SSH port must be between 1 and 65535.")
    identity = operator_path(data.get("identity_file"))
    known = operator_path(data.get("known_hosts_file"))
    network = data.get("network")
    if network is not None and (not isinstance(network, str) or not 1 <= len(network) <= 72):
        raise ValueError("The route network label must contain 1 to 72 characters.")
    state_id = data.get("core_state_id")
    if "core_state_id" in data and (not isinstance(state_id, str) or str(UUID(state_id)) != state_id):
        raise ValueError("Use a canonical destination state UUID for the Core route.")
    link = None
    if "discovery" in data:
        if state_id is None:
            raise ValueError("A Professional Discovery binding requires a fixed Core route.")
        link = discovery_link(data["discovery"])
    options = ["-F", empty_config, "-i", str(identity), "-o", f"User={user}", "-o", f"Port={port}",
               "-o", f'UserKnownHostsFile="{known}"', "-o", f"GlobalKnownHostsFile={empty_config}",
               "-o", f"HostKeyAlias=vincula-{node_id}",
               "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no"]
    if "identity_agent" in data:
        options += identity_agent_options(data["identity_agent"], identity)
    bind = str(ip_address(data["bind_address"])) if data.get("bind_address") is not None else None
    if bind is not None:
        options += ["-o", f"BindAddress={bind}"]
    relay = ssh_relay(data["relay"], empty_config, node_id) if "relay" in data else None
    if relay is not None:
        if state_id is None:
            raise ValueError("An SSH relay requires a fixed Core destination identity.")
        IPv4Address(host)
        if bind is not None:
            IPv4Address(bind)
        if alternate_route is not None:
            IPv4Address(alternate_route.destination)
            if alternate_route.address.bind_address is not None:
                IPv4Address(alternate_route.address.bind_address)
    return Route(host, tuple(options), (identity, known), network, state_id, link,
                 SSHAddress(host, port, bind), alternate_route, relay)


def ssh_relay(data, empty_config, node_id):
    if not isinstance(data, dict) or data.keys() != {"node_id", "ssh", "target"}:
        raise ValueError("An SSH relay requires a registered node, login and fixed target endpoint.")
    relay_id, connection, target = data["node_id"], data["ssh"], data["target"]
    if (not isinstance(relay_id, str) or str(UUID(relay_id)) != relay_id or relay_id == node_id or
            not isinstance(connection, dict) or connection.keys() -
            {"host", "port", "user", "identity_file", "identity_agent", "known_hosts_file", "bind_address", "network"} or
            not isinstance(target, dict) or target.keys() != {"host", "port"}):
        raise ValueError("Invalid single-hop SSH relay.")
    relay_route = ssh_route(connection, empty_config, relay_id)
    IPv4Address(relay_route.destination)
    if relay_route.address.bind_address is not None:
        IPv4Address(relay_route.address.bind_address)
    port = target["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("The SSH relay target needs a valid TCP port.")
    if not isinstance(target["host"], str):
        raise ValueError("The SSH relay target requires an IP address.")
    return SSHRelay(relay_id, relay_route, SSHAddress(str(IPv4Address(target["host"])), port))


def configured_route(entry, legacy, empty_config, node_id, family):
    if "legacy_route" in entry:
        if "ssh" in entry or entry["legacy_route"] not in ("ubuntu", "windows"):
            raise ValueError("Choose exactly one SSH route for a node.")
        previous = legacy.get(entry["legacy_route"])
        if previous.route is None or previous.family != family:
            raise ValueError("The selected legacy route does not match this remote node.")
        return previous.route
    if "ssh" in entry:
        return ssh_route(entry["ssh"], empty_config, node_id)
    return None


def node_from_config(entry, legacy, empty_config):
    if not isinstance(entry, dict) or entry.keys() - {"id", "label", "family", "aliases", "ssh", "legacy_route"}:
        raise ValueError("Invalid registered node fields.")
    node_id = entry.get("id")
    if not isinstance(node_id, str) or str(UUID(node_id)) != node_id:
        raise ValueError("Use a canonical UUID as the node ID.")
    label, family = entry.get("label"), entry.get("family")
    aliases = entry.get("aliases", [])
    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 120 or family not in ("windows", "linux"):
        raise ValueError("Each node needs a label and a supported OS family.")
    if not isinstance(aliases, list) or not all(isinstance(alias, str) for alias in aliases):
        raise ValueError("Node aliases must be strings.")
    route = configured_route(entry, legacy, empty_config, node_id, family)
    return Node(node_id, label, family, tuple(aliases), route)


def desktop_member(entry, registry):
    if not isinstance(entry, dict) or set(entry) != {"node_id", "x", "y"}:
        raise ValueError("Each desktop member needs node_id, x and y.")
    if type(entry["x"]) is not int or type(entry["y"]) is not int:
        raise ValueError("Desktop positions must use integer grid coordinates.")
    node_id = entry["node_id"]
    if (not isinstance(node_id, str) or str(UUID(node_id)) != node_id
            or registry is not None and registry.get(node_id).node_id != node_id):
        raise ValueError("Desktop members must use canonical node IDs.")
    return DesktopMember(node_id, entry["x"], entry["y"])


def desktop_from_config(data, registry):
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) != {"primary", "members", "clipboard"}:
        raise ValueError("The desktop group needs primary, members and clipboard.")
    members = data["members"]
    if not isinstance(members, list) or not 1 <= len(members) <= MAX_NODES:
        raise ValueError(f"Register between 1 and {MAX_NODES} desktop members.")
    if type(data["clipboard"]) is not bool:
        raise ValueError("Desktop clipboard must be a boolean.")
    layout = tuple(desktop_member(entry, registry) for entry in members)
    identities = {entry.node_id for entry in layout}
    positions = {(entry.x, entry.y) for entry in layout}
    if len(identities) != len(layout) or len(positions) != len(layout):
        raise ValueError("Desktop members and their positions must be unique.")
    if not isinstance(data["primary"], str) or data["primary"] not in identities:
        raise ValueError("The desktop primary must be one of its registered members.")
    return Desktop(data["primary"], layout, data["clipboard"])


def from_document(config, legacy, empty_config):
    if (not isinstance(config, dict) or not {"local", "nodes"} <= config.keys() <= {"local", "nodes", "desktop"}
            or not isinstance(config["nodes"], list)):
        raise ValueError("The node registry must contain local and nodes.")
    if not 1 <= len(config["nodes"]) <= MAX_NODES:
        raise ValueError(f"Register between 1 and {MAX_NODES} nodes.")
    registry = Registry(config["local"], (node_from_config(item, legacy, empty_config) for item in config["nodes"]))
    if registry.get(registry.local_id).family != legacy.get(legacy.local_id).family:
        raise ValueError("The local node's OS family must match the running server.")
    for node in registry.nodes:
        relay = node.route.relay if node.route is not None else None
        if relay is not None and (registry.get(relay.node_id).node_id != relay.node_id or
                                  relay.node_id == registry.local_id):
            raise ValueError("A relay must be a different registered remote node.")
    registry.desktop = desktop_from_config(config.get("desktop"), registry)
    return registry


def from_service_document(document, local_family, empty_config):
    """Validate an explicit Core catalog, with no user/legacy route fallback.

    local_family is the wrapper's actual OS family. Missing peer routes remain
    not configured; validation does not attest files, providers or connections.
    """
    if local_family not in ("linux", "windows"):
        raise ValueError("Supply the running service's supported OS family.")
    local_id = document.get("local") if isinstance(document, dict) else None
    if not isinstance(local_id, str) or str(UUID(local_id)) != local_id:
        raise ValueError("The service catalog needs a canonical local node UUID.")
    entries = document.get("nodes")
    if isinstance(entries, list) and any(isinstance(entry, dict) and "legacy_route" in entry for entry in entries):
        raise ValueError("Service catalogs require explicit SSH routes, never legacy_route.")
    # from_document needs a family reference. This private one-node baseline
    # contains no routes and is never returned or used as a fallback catalog.
    baseline = Registry(local_id, (Node(local_id, "Local service", local_family),))
    return from_document(document, baseline, empty_config)


@synchronized
def load_service(path, local_family, empty_config):
    """Read only the explicit bounded catalog; errors never select other sources.

    This validates configuration, not a live worker, OS identity provider,
    private-key availability, SSH authentication or destination reachability.
    """
    if path is None:
        raise ValueError("Specify an explicit service registry path.")
    with Path(path).open("rb") as source:
        raw = source.read(MAX_SERVICE_DOCUMENT_BYTES + 1)
    if len(raw) > MAX_SERVICE_DOCUMENT_BYTES:
        raise ValueError("The service node registry exceeds its one MiB limit.")
    return from_service_document(json.loads(raw.decode("utf-8-sig")), local_family, empty_config)


@synchronized
def load(path, legacy, empty_config):
    if path is None:
        return legacy
    with path.open(encoding="utf-8-sig") as file:
        return from_document(json.load(file), legacy, empty_config)
