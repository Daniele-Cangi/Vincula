# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Owner-local provisioning for the optional graphical desktop runtime.

SSH authenticates the owner; the installed deployment selects every executable
and path. Requests contain public group identities, never certificates or argv.
"""

import argparse
from dataclasses import dataclass, replace
import hashlib
from ipaddress import ip_address, IPv4Address, IPv6Address
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import desktop_backend as backend
import desktop_deskflow as deskflow
import desktop_layout
import desktop_managed as managed
import desktop_security as security
import desktop_ssh
import desktop_supervisor as supervisor
import node_registry
import node_ssh
import nodes


PORT_POLICY = "desktop-ports.json"
MAX_FALLBACK_PORTS = 8


def home():
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"]) / "Vincula-Desktop"
    return Path.home() / ".local/share/vincula-desktop"


def private_read(path, limit=1024 * 1024):
    path = Path(path)
    info = path.lstat()
    managed.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and not getattr(info, "st_file_attributes", 0) & 0x400, "Invalid desktop metadata file.")
    security.private_file(path)
    raw = desktop_ssh.bounded_file(path, limit)
    return raw


def deployment():
    root = home()
    security.private_directory(root, create=False)
    value = desktop_ssh.decode(private_read(root / "deployment.json"))
    managed.require(isinstance(value, dict) and set(value) == {
        "protocol", "artifact_root", "artifact_manifest_file", "artifact_manifest_sha256", "port", "enabled"}
        and type(value["protocol"]) is int and value["protocol"] == 1 and value["enabled"] is True,
        "The optional desktop runtime has not been enabled by its owner.")
    managed.require(type(value["port"]) is int and 1024 <= value["port"] <= 65535,
                    "Invalid installed desktop port.")
    for field in ("artifact_root", "artifact_manifest_file"):
        managed.require(isinstance(value[field], str) and Path(value[field]).is_absolute(),
                        "Installed artifact paths must be absolute.")
    artifact = backend.verify_artifact_manifest(private_read(value["artifact_manifest_file"]),
                                              approved_sha256=value["artifact_manifest_sha256"])
    manifest = artifact.manifest
    managed.require(manifest.platform == ("windows" if sys.platform == "win32" else "linux")
                    and deskflow.MANAGED_CAPABILITIES <= set(manifest.capabilities),
                    "Install the managed desktop build for this platform.")
    engine = Path(value["artifact_root"]) / manifest.engine_file
    managed.artifact_approval(dict(manifest.files)[manifest.engine_file], engine)
    # Dependencies are part of the approved artifact, not just its executable.
    for name, expected in manifest.files:
        path = Path(value["artifact_root"]) / name
        info = path.lstat()
        managed.require(stat.S_ISREG(info.st_mode) and not path.is_symlink()
                        and not getattr(info, "st_file_attributes", 0) & 0x400,
                        "Invalid installed artifact file.")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
        managed.require(digest.hexdigest() == expected, "Installed artifact integrity check failed.")
    return value, artifact, engine


def allowed_ports(preferred):
    """Read the owner's pre-authorized per-session alternatives."""
    try:
        policy = desktop_ssh.decode(private_read(home() / PORT_POLICY, 2048))
    except FileNotFoundError:
        return [preferred]
    managed.require(isinstance(policy, dict) and set(policy) == {"version", "fallback_ports"}
                    and type(policy["version"]) is int and policy["version"] == 1,
                    "Invalid desktop port policy.")
    ports = policy["fallback_ports"]
    managed.require(isinstance(ports, list) and len(ports) <= MAX_FALLBACK_PORTS
                    and all(type(port) is int and 1024 <= port <= 65535 for port in ports)
                    and len(set(ports)) == len(ports) and preferred not in ports,
                    "Invalid desktop fallback ports.")
    return [preferred, *ports]


def available_ports(ports):
    """Probe the same IPv4 wildcard that the approved primary uses."""
    available = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            if sys.platform == "win32":
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                listener.bind(("0.0.0.0", port))
            except OSError:
                continue
            available.append(port)
    return available


def session_port(config, message):
    port = message.get("port", config["port"])
    managed.require(type(port) is int and port in allowed_ports(config["port"]),
                    "The selected desktop port is outside the owner policy.")
    return port


@dataclass(frozen=True)
class PairedOrigin:
    grant: str
    node_id: str
    catalog: Path

    def __post_init__(self):
        desktop_ssh.canonical_uuid(self.grant)
        desktop_ssh.canonical_uuid(self.node_id)


def catalog_path(core_catalog=None):
    selected = desktop_ssh.default_registry_path()
    selection = desktop_ssh.default_directory().parent / "catalog.json"
    if (core_catalog is None or selected.exists() or os.environ.get("VINCULA_NODE_REGISTRY")
            or selection.exists()):
        return selected
    return core_catalog


def catalog(node_id, core_catalog=None):
    before = nodes.snapshot(catalog_path(core_catalog))
    managed.require(before["registry"] is not None and before["registry"]["local"] == node_id,
                    "This SSH route does not identify the selected node.")
    return before


def inspect(request, *, core_catalog=None):
    managed.require(set(request) == {"action", "node_id"}, "Invalid inspect fields.")
    desktop_ssh.canonical_uuid(request["node_id"])
    before = catalog(request["node_id"], core_catalog)
    config, artifact, _ = deployment()
    endpoint = supervisor.request(desktop_ssh.default_directory(), {"action": "status"})
    managed.require(endpoint.get("ok") is True and endpoint["session"]["state"] not in supervisor.ACTIVE,
                    "Stop the existing desktop group before starting another.")
    ports = allowed_ports(config["port"])
    result = {"node_id": request["node_id"], "revision": before["revision"],
              "family": artifact.manifest.platform, "helper_sha256": desktop_ssh.implementation_digest(),
              "port": config["port"], "allowed_ports": ports}
    if artifact.manifest.platform == "windows":
        result["available_ports"] = available_ports(ports)
    return result


def authenticated_primary_address(connection):
    fields = connection.split()
    if len(fields) != 4:
        raise ValueError("The SSH session has no authenticated primary address.")
    address = ip_address(fields[0])
    if isinstance(address, IPv6Address):
        address = address.ipv4_mapped
    if (not isinstance(address, IPv4Address) or address.is_unspecified or address.is_multicast
            or address == IPv4Address("255.255.255.255")):
        raise ValueError("The desktop data channel needs a unicast IPv4 address.")
    return str(address)


def paired_layout(layout, registry, pairing, node_id, *, document=None):
    group = node_registry.desktop_from_config(layout, None)
    if group is None or node_id not in {member.node_id for member in group.members}:
        raise ValueError("The destination must belong to the selected group.")
    desktop_layout.compile_desktop(group)
    members = {member.node_id for member in group.members}
    known = {node.node_id: node for node in registry.nodes if node.node_id in members}
    primary = known.get(group.primary)
    if primary is not None and primary.family != "windows":
        raise ValueError("This managed desktop build currently requires a Windows primary.")
    if pairing.node_id != group.primary:
        # Only the authenticated primary can provide a group the destination
        # has not already registered or supply its own connection address.
        if set(known) != members:
            raise ValueError("The remote primary and members must be registered for this controller.")
    if group.primary == node_id:
        return None
    if primary is not None and primary.route is not None and primary.route.configured():
        if document is not None and pairing.node_id == group.primary:
            entry = nodes.selected_node(document, group.primary)
            if "alternate" in entry.get("ssh", {}):
                observed = observed_primary_address(entry, primary, node_id)
                if observed is not None:
                    return observed
        return route_address(registry, group.primary)
    if pairing.node_id != group.primary:
        raise ValueError("The client needs a configured route to the primary.")
    return authenticated_primary_address(os.environ.get("SSH_CONNECTION", ""))


def observed_primary_route(entry, route, address):
    ssh = entry["ssh"]
    if "alternate" not in ssh:
        return replace(route, destination=address)
    # Retain the source bind and port of the leg on which the primary was
    # observed. Only an unbound Wi-Fi leg may be renumbered.
    alternate = node_registry.alternate_ssh(ssh)
    if address == alternate["host"]:
        chosen = alternate
    else:
        chosen = next((candidate for candidate in (ssh, alternate)
                       if candidate.get("bind_address") is None
                       and candidate["network"].strip().casefold() in {"wi-fi", "wifi"}), None)
    if chosen is None:
        return None
    return node_registry.ssh_route({**chosen, "host": address}, node_ssh.EMPTY_CONFIG, entry["id"])


def observed_primary_address(entry, primary, node_id):
    """Use a changed primary address only after verifying the saved identity there."""
    connection = os.environ.get("SSH_CONNECTION")
    route = primary.route
    if node_id == primary.node_id or not connection or "ssh" not in entry or route is None or not route.configured():
        return None
    try:
        address = authenticated_primary_address(connection)
        if IPv4Address(address).is_loopback or address == route.destination:
            return None
        candidate = observed_primary_route(entry, route, address)
        if candidate is None:
            return None
        if candidate.core_state_id is not None:
            node_ssh.core_node_info(candidate, primary.node_id, primary.family)
        else:
            node_ssh.run(candidate, "ssh", ("-nT",), ("exit 0",), subprocess.DEVNULL, timeout=3)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return address


def provision(request, *, pairing=None):
    managed.require(set(request) - {"port"} == {"action", "node_id", "session_id", "desktop", "expected_revision"},
                    "Invalid provisioning fields.")
    node_id, session = request["node_id"], request["session_id"]
    desktop_ssh.canonical_uuid(node_id)
    desktop_ssh.canonical_uuid(session)
    before = catalog(node_id, pairing.catalog if pairing is not None else None)
    managed.require(before["revision"] == request["expected_revision"], "The destination catalog changed.")
    if pairing is None:
        candidate = dict(before["registry"], desktop=request["desktop"])
        registry = nodes.validate(candidate)
        managed.require(registry.desktop is not None and node_id in {member.node_id for member in registry.desktop.members},
                        "The destination must belong to the selected group.")
        managed.require(registry.get(registry.desktop.primary).family == "windows",
                        "This managed desktop build currently requires a Windows primary.")
        primary = registry.get(registry.desktop.primary)
        address = observed_primary_address(nodes.selected_node(candidate, primary.node_id), primary, node_id)
    else:
        document = before["registry"]
        address = paired_layout(request["desktop"], nodes.validate(document), pairing, node_id, document=document)
    config, artifact, engine = deployment()
    port = session_port(config, request)
    status = supervisor.request(desktop_ssh.default_directory(), {"action": "status"})
    managed.require(status.get("ok") is True and status["session"]["state"] not in supervisor.ACTIVE,
                    "A desktop session already owns this node.")
    profile = home() / "profiles" / session
    managed.require(not profile.exists() and not profile.is_symlink(), "Use a fresh desktop session identity.")
    security.private_directory(profile)
    # The engine creates its private PEM locally. Its bytes never cross Python/SSH.
    result = subprocess.run([str(engine), "--vincula-provision", str(profile),
                             "--vincula-session", session, "--vincula-node", node_id],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20,
                            env=managed.runtime_environment(),
                            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    managed.require(result.returncode == 0 and len(result.stdout) <= 4096, "Local TLS provisioning failed.")
    public = desktop_ssh.decode(result.stdout)
    managed.require(set(public) == {"protocol", "session_id", "node_id", "fingerprint_sha256", "certificate_reference"}
                    and public["protocol"] == 1 and public["session_id"] == session and public["node_id"] == node_id
                    and Path(public["certificate_reference"]) == profile / "tls/identity.pem",
                    "Invalid local TLS provisioning receipt.")
    backend.valid_digest(public["fingerprint_sha256"])
    security.private_file(profile / "tls/identity.pem")
    if pairing is None and before["registry"].get("desktop") != request["desktop"]:
        before = nodes.execute({"action": "desktop", "desktop": request["desktop"],
                                "expected_revision": before["revision"]}, desktop_ssh.default_registry_path())
    receipt = {"node_id": node_id, "session_id": session, "desktop": request["desktop"],
               "revision": before["revision"], "pin": public["fingerprint_sha256"]}
    if pairing is not None:
        receipt.update(core_grant=pairing.grant, primary_address=address)
    elif address is not None:
        receipt["primary_address"] = address
    if "port" in request:
        receipt["port"] = port
    supervisor.atomic_json(profile / "provision.json", receipt)
    reply = {"node_id": node_id, "session_id": session, "revision": before["revision"],
             "pin": receipt["pin"], "helper_sha256": desktop_ssh.implementation_digest()}
    if "port" in receipt:
        reply["port"] = port
    return reply


def route_address(registry, primary):
    route = registry.get(primary).route
    managed.require(route is not None and route.configured(), "The client needs a configured route to the primary.")
    # ssh -G expands operator-owned aliases without connecting. Only HostName is used.
    import node_ssh
    result = subprocess.run([str(node_ssh.executable("ssh")), "-G", *route.options, route.destination],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
                            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    managed.require(result.returncode == 0 and len(result.stdout) <= 128 * 1024, "Cannot resolve the primary SSH route.")
    values = [line.partition(" ")[2].strip() for line in result.stdout.decode("utf-8", "strict").splitlines()
              if line.startswith("hostname ")]
    managed.require(len(values) == 1, "The primary route has no unambiguous host.")
    addresses = socket.getaddrinfo(values[0], None, socket.AF_INET, socket.SOCK_STREAM)
    ips = {item[4][0] for item in addresses}
    managed.require(len(ips) == 1, "The primary route must resolve to one authorized IPv4 address.")
    return ips.pop()


def configure(request, *, pairing=None):
    managed.require(set(request) == {"action", "node_id", "group"}, "Invalid profile fields.")
    node_id, group = request["node_id"], backend.GroupManifest.from_document(request["group"])
    before = catalog(node_id, pairing.catalog if pairing is not None else None)
    managed.require(dict(group.revisions).get(node_id) == before["revision"], "The destination catalog changed.")
    profile = home() / "profiles" / group.session_id
    receipt = desktop_ssh.decode(private_read(profile / "provision.json", 32768))
    session_layout = pairing is not None and "primary_address" in receipt
    layout = receipt["desktop"] if session_layout else before["registry"]["desktop"]
    expected = {"node_id": node_id, "session_id": group.session_id,
                "desktop": layout, "revision": before["revision"], "pin": dict(group.tls_pins)[node_id]}
    if pairing is not None:
        expected["core_grant"] = pairing.grant
    if "primary_address" in receipt:
        expected["primary_address"] = receipt["primary_address"]
    if "port" in receipt:
        expected["port"] = receipt["port"]
    managed.require(receipt == expected, "The group differs from the local provision receipt.")
    desktop = node_registry.desktop_from_config(layout, None)
    managed.require(group.clipboard == desktop.clipboard and group.primary == desktop.primary
                    and {(s.node_id, s.x, s.y) for s in group.screens}
                    == {(s.node_id, s.x, s.y) for s in desktop.members}, "The desktop layout changed.")
    config, artifact, engine = deployment()
    port = session_port(config, receipt)
    primary_address = None
    if node_id != group.primary:
        primary_address = (receipt["primary_address"] if "primary_address" in receipt else
                           route_address(nodes.validate(before["registry"]), group.primary))
    bind = "0.0.0.0"
    if primary_address is not None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect((primary_address, port))  # Select source address; send no datagram.
            bind = route.getsockname()[0]
    paths = deskflow.LocalPaths(artifact.manifest.platform, config["artifact_root"], str(profile),
                               str(profile / "tls/identity.pem"))
    prepared = deskflow.compile_profile(group, node_id, artifact, paths,
                                        deskflow.NetworkProfile(bind, port, primary_address))
    for name, text in prepared.files:
        path = profile / name
        security.private_directory(path.parent)
        with path.open("xb") as stream:
            security.protect_new_file(path)
            if sys.platform != "win32":
                os.chmod(path, 0o600)
            stream.write(text.encode("utf-8"))
    managed_config = {"group": group.to_document(), "node_id": node_id,
                      "settings_file": str(profile / deskflow.SETTINGS_FILENAME),
                      "state_file": str(profile / "state.conf"),
                      "binary_sha256": dict(artifact.manifest.files)[artifact.manifest.engine_file],
                      "owner_consent": True}
    command = {"name": "engine", "argv": list(prepared.argv), "cwd": str(profile), "managed": managed_config}
    if pairing is not None:
        supervisor.atomic_json(profile / "paired-command.json",
                               {"node_id": node_id, "revision": before["revision"],
                                "core_grant": pairing.grant, "command": command, "desktop": layout})
    return {"node_id": node_id, "command": command}


def paired_session(binding, core_grant):
    desktop_ssh.canonical_uuid(core_grant)
    profile = home() / "profiles" / desktop_ssh.canonical_uuid(binding["session_id"])
    sealed = desktop_ssh.decode(private_read(profile / "paired-command.json", 65536))
    scope = {name: binding[name] for name in ("node_id", "revision")} | {"core_grant": core_grant}
    if not isinstance(sealed, dict) or set(sealed) - (scope.keys() | {"command", "desktop"}):
        raise ValueError("Invalid paired desktop session record.")
    managed.require(all(sealed.get(name) == value for name, value in scope.items())
                    and isinstance(sealed.get("command"), dict),
                    "The paired desktop command belongs to another session or grant.")
    return sealed


def execute(request, *, pairing=None, core_catalog=None):
    managed.require(isinstance(request, dict), "Supply a desktop node request.")
    action = request.get("action")
    managed.require(action in {"inspect", "provision", "configure"}, "Unsupported desktop node operation.")
    if action == "inspect":
        result = inspect(request, core_catalog=pairing.catalog if pairing is not None else core_catalog)
    else:
        result = (provision if action == "provision" else configure)(request, pairing=pairing)
    return {"ok": True, "result": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-catalog", type=Path)
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(65537)
        managed.require(len(raw) <= 65536, "Desktop node request too large.")
        reply = execute(desktop_ssh.decode(raw), core_catalog=args.core_catalog)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        reply = {"ok": False, "error": "Runtime desktop non disponibile, occupato o configurazione cambiata. Verifica il nodo."}
    print(json.dumps(reply, ensure_ascii=True), flush=True)
    return 0 if reply["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
