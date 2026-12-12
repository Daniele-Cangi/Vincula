# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Local desktop entry point for one Professional Core association."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from importlib.util import find_spec
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic
from types import SimpleNamespace
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import discovery_bridge
import local_process
import nodes
import professional
import transfer_storage as storage


def inventory_state():
    return Path(os.environ.get("VINCULA_DISCOVERY_STATE") or discovery_bridge._state_directory())


def discovery_client(python=None, state=None):
    default_state = discovery_bridge._state_directory()
    state = Path(state) if state is not None else inventory_state()
    python = python or os.environ.get("VINCULA_DISCOVERY_PYTHON")
    if not python:
        installed = discovery_bridge._installation(default_state)
        if installed and installed.module:
            python = installed.executable
        elif find_spec("vincula_discovery") is not None:
            python = sys.executable
    professional.require(python, "Installa il runtime Python di Vincula Discovery.")
    return professional.Discovery(python, state)


def selectable_networks(discovery):
    rows = discovery.call("interfaces").get("interfaces")
    professional.require(isinstance(rows, list) and len(rows) <= 128,
                         "Discovery non ha restituito le interfacce di rete.")
    addresses = {}
    for row in rows:
        name, raw = row["name"], row["address"]
        professional.require(isinstance(name, str) and 1 <= len(name) <= 180 and name.isprintable()
                             and isinstance(raw, str), "Discovery ha restituito un’interfaccia non valida.")
        address = IPv4Address(raw)
        if not (address.is_loopback or address.is_multicast or address.is_unspecified):
            addresses.setdefault(str(address), {"name": name, "address": str(address)})
    professional.require(addresses, "Connetti il controller a una rete IPv4 prima di generare il ticket.")
    return list(addresses.values())


def nearby_link_results(discovery, stopped):
    links = [link for link in selectable_networks(discovery) if not IPv4Address(link["address"]).is_link_local]
    for offset in range(0, len(links), local_process.BATCH_LIMIT):
        if stopped():
            return
        batch = links[offset:offset + local_process.BATCH_LIMIT]
        results = discovery.discover_links([link["name"] for link in batch])
        yield from zip(batch, results, strict=True)


def nearby_devices(discovery, *, stopped=lambda: False):
    """Browse the local IPv4 links using the provider's Vincula-only service probe."""
    devices, inspected, failed, addresses = [], 0, [], set()
    for link, result in nearby_link_results(discovery, stopped):
        candidates = result.get("candidates") if isinstance(result, dict) else None
        if (not isinstance(candidates, list) or len(candidates) > 128
                or type(result.get("schema_version")) is not int or result["schema_version"] != 1):
            failed.append(link["name"])
            continue
        inspected += 1
        for candidate in candidates:
            if not isinstance(candidate, dict) or candidate.get("status") not in {"compatible", "unverified_candidate"}:
                continue
            endpoint = candidate.get("endpoint")
            if candidate["status"] == "compatible" and isinstance(endpoint, dict):
                try:
                    address = IPv4Address(endpoint.get("address"))
                except ValueError:
                    pass
                else:
                    if not (address.is_loopback or address.is_multicast or address.is_unspecified
                            or address.is_link_local or address == IPv4Address("255.255.255.255")):
                        addresses.add(address)
            name, instance = candidate.get("label"), candidate.get("instance")
            if not isinstance(instance, str) or not 1 <= len(instance) <= 128 or not instance.isprintable():
                continue
            if not isinstance(name, str) or not 1 <= len(name) <= 48 or not name.isprintable():
                name = "Dispositivo Vincula"
            devices.append({"name": name, "instance": instance, "network": link["name"],
                            "bind": link["address"], "compatible": candidate["status"] == "compatible"})
    return {"devices": devices, "inspected": inspected, "failed": failed,
            "addresses": [str(address) for address in sorted(addresses)]}


def reconnect_candidates(discovery, source):
    from professional_inventory import active_arp, arp_links, local_inventory

    deadline = monotonic() + (55 if source == "active" else 11)

    def stopped():
        return monotonic() >= deadline

    if source == "presence":
        return nearby_devices(discovery, stopped=stopped)["addresses"][:64]
    if source == "neighbors":
        try:
            passive = local_inventory(discovery.state, resolve_names=False, ipv4_only=True)["devices"]
        except (ImportError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            passive = []
        return list(dict.fromkeys(row["address"] for row in passive if row["source"] == "arp"))[:64]

    def scan(scope):
        try:
            return active_arp(scope, stopped, resolve_names=False)["devices"]
        except (ImportError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            return []

    addresses = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for rows in pool.map(scan, (scope for scope in arp_links() if scope["profile"] is not None)):
            addresses.update(dict.fromkeys(row["address"] for row in rows))
    return list(addresses)[:64]


def device_controller_active(discovery):
    if sys.platform == "win32":
        # Discovery's CLI uses PowerShell for Task Scheduler status. Query the
        # exact task through COM so refreshing the desktop never opens a console.
        import pythoncom
        from pywintypes import com_error
        from win32com.client import Dispatch
        from vincula_discovery.daemon import status as presence_status
        from vincula_discovery.service import service_name

        pythoncom.CoInitialize()
        try:
            scheduler = Dispatch("Schedule.Service")
            scheduler.Connect()
            task = scheduler.GetFolder("\\").GetTask(service_name(discovery.state, "controller"))
            return task.State == 4 and presence_status(discovery.state, "controller")["status"] == "listening"
        except (com_error, OSError, ValueError, KeyError):
            return False
        finally:
            pythoncom.CoUninitialize()
    argv = [str(discovery.python), "-I", "-B", "-m", "vincula_discovery", "service", "status",
            "--role=controller", f"--state-dir={discovery.state}"]
    try:
        status = json.loads(local_process.capture(argv, timeout=12, max_output=65536))
    except (OSError, ValueError, TimeoutError, subprocess.SubprocessError, local_process.CleanupUnconfirmed):
        return False
    return isinstance(status, dict) and status.get("status") == "listening" and status.get("launcher") == "active"


def controller_identity(parent, origin):
    """Create one reusable, account-private OpenSSH identity per Core UUID."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    parent = storage._directory(parent, create=True, private=True)
    target = parent / professional.identity(origin)
    if not os.path.lexists(target):
        stage = parent / (".identity-" + uuid4().hex)
        storage._make_directory(stage)
        try:
            key = Ed25519PrivateKey.generate()
            payloads = {
                "id_ed25519": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                serialization.NoEncryption()),
                "id_ed25519.pub": key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                               serialization.PublicFormat.OpenSSH) + b"\n",
            }
            for name, payload in payloads.items():
                with storage._open(stage / name, create=True, write=True, private=True) as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
            try:
                storage.publish_new(stage, target)
            except FileExistsError:
                pass  # The winning directory is verified below.
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    storage._directory(target, private=True)
    private, public = target / "id_ed25519", target / "id_ed25519.pub"
    with storage._open(private, private=True) as incoming:
        key = serialization.load_ssh_private_key(incoming.read(8193), password=None)
    professional.require(isinstance(key, Ed25519PrivateKey), "L’identità del controller non è Ed25519.")
    expected = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b"\n"
    with storage._open(public, private=True) as incoming:
        professional.require(incoming.read(len(expected) + 1) == expected, "La chiave pubblica del controller è cambiata.")
    return private, public


def emit(state, **fields):
    print(json.dumps({"state": state, **fields}, ensure_ascii=True), flush=True)


def core_release(package):
    """The Professional ZIP embeds the platform-independent Core release."""
    release = package / "core" if (package / "vincula.py").is_file() else package
    professional.require((release / professional.MANIFEST_NAME).is_file(),
                         "Apri Vincula da un pacchetto Core verificato per creare il ticket.")
    return release


def configure_ticket_provider(settings, initiators):
    """Keep delegated issuance tied to owner-selected paths and peer UUIDs."""
    import jobs

    approved = sorted({professional.identity(item) for item in initiators})
    professional.require(len(approved) <= 16, "Seleziona al massimo sedici origini autorizzate.")
    folder = storage._directory(jobs.ROOT, private=True)
    target = folder / jobs.PAIRING_PROVIDER
    settings = {**settings, "version": 1, "initiators": approved}
    raw = json.dumps(settings, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    professional.require(len(raw) <= 16384, "La configurazione del provider supera il limite.")
    stage = folder / (".ticket-provider-" + uuid4().hex)
    try:
        with storage._open(stage, create=True, private=True, write=True) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if os.path.lexists(target):
            with storage._open(target, private=True):
                pass
        os.replace(stage, target)
        storage._sync_directory(folder)
    finally:
        stage.unlink(missing_ok=True)


def ticket_options(catalog, registry, release, pin, networks):
    """Expose selectable catalog identities and the local delegation settings."""
    import jobs

    registered = nodes.validate(registry)
    try:
        _, keys = jobs.node_ssh.read_managed_keys(jobs.ROOT / jobs.node_ssh.KEYS_FILE)
    except (OSError, ValueError):
        keys = {}
    try:
        with storage._open(jobs.ROOT / jobs.PAIRING_PROVIDER, private=True) as stream:
            provider = json.loads(stream.read(16385))
        if not isinstance(provider, dict) or not isinstance(provider.get("initiators"), list):
            provider = {}
    except (OSError, ValueError):
        provider = {}
    configured = (provider.get("catalog") == str(catalog) and provider.get("release") == str(release)
                  and provider.get("pin") == pin)
    local_id = registered.local_id
    labels = {node.node_id: node.label for node in registered.nodes}
    controllers = [{"id": node.node_id, "label": node.label} for node in registered.nodes
                   if (node.node_id == local_id and configured
                       or node.route is not None and node.route.core_state_id is not None and node.route.configured())]
    return {"networks": networks, "controllers": controllers,
            "initiators": [{"id": key, "label": labels.get(key, key)} for key, entry in keys.items() if entry.binding],
            "delegation": {"initiators": provider.get("initiators", []) if configured else [],
                           "bind": provider.get("bind") if configured else None}}


def _cancel_on_input():
    cancelled = Event()

    def watch():
        sys.stdin.buffer.raw.read(1)  # EOF or the cancel byte from the owner.
        cancelled.set()

    Thread(target=watch, daemon=True).start()
    return cancelled


def _pair_options(catalog, origin, release, pin, bind, output):
    private, public = controller_identity(catalog.parent / "professional-identity", origin)
    return SimpleNamespace(registry=str(catalog), bind=bind, identity_file=str(private),
                           identity_agent=None, controller_public_key=str(public),
                           release="core-" + pin[:12], approved_sha256=pin, release_dir=str(release),
                           ticket_output=str(output), endpoint_index=0)


def serve_ticket(initiator):
    import jobs
    from professional_handoff import ActivationPending, MAX_BODY, pair_core

    with storage._open(jobs.ROOT / jobs.PAIRING_PROVIDER, private=True) as stream:
        settings = json.loads(stream.read(16385))
    professional.require(professional.identity(initiator) in [settings["origin"], *settings["initiators"]],
                         "Il proprietario non ha abilitato questo controller.")
    catalog, release = Path(settings["catalog"]), Path(settings["release"])
    professional.require(release == Path(__file__).resolve().parents[1],
                         "Il pacchetto del provider è cambiato.")
    origin = professional.identity(settings["origin"])
    discovery = professional.Discovery(settings["discovery_python"], settings["discovery_state"])
    with TemporaryDirectory(prefix="vincula-delegated-ticket-") as directory:
        target = Path(directory).resolve() / "ticket.json"
        options = _pair_options(catalog, origin, release, settings["pin"], settings["bind"], target)

        def publish(state):
            if state == "ticket":
                with storage._open(target, private=True) as stream:
                    ticket = json.loads(stream.read(MAX_BODY + 1))
                emit("ticket", origin=origin, ticket=ticket)

        try:
            result = pair_core(discovery, options, expected_origin=origin, notify=publish, cancelled=_cancel_on_input())
        except ActivationPending:
            emit("activation_pending")
            return
    emit("active", node=professional.identity(result["node_info"]["node_id"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("options")
    commands.add_parser("devices-window")
    commands.add_parser("devices-list")
    commands.add_parser("devices-discover")
    reconnect = commands.add_parser("reconnect-candidates")
    source = reconnect.add_mutually_exclusive_group()
    source.add_argument("--presence", dest="source", action="store_const", const="presence")
    source.add_argument("--active", dest="source", action="store_const", const="active")
    reconnect.set_defaults(source="neighbors")
    inventory = commands.add_parser("devices-inventory")
    inventory.add_argument("--dhcp-only", action="store_true", help="legge i lease senza usare cache ARP/NDP o DNS")
    commands.add_parser("join")
    commands.add_parser("join-preview")
    bundle = commands.add_parser("pack-tickets")
    bundle.add_argument("--output", type=Path, required=True)
    bundle.add_argument("tickets", type=Path, nargs="+")
    provider = commands.add_parser("configure-ticket-provider")
    provider.add_argument("--initiator", action="append", default=[])
    provider.add_argument("--bind", required=True)
    serve = commands.add_parser("serve-ticket")
    serve.add_argument("--initiator", required=True)
    collect = commands.add_parser("collect-tickets")
    collect.add_argument("--controller", action="append", required=True)
    collect.add_argument("--ticket-output", type=Path, required=True)
    collect.add_argument("--cancel-stdin", action="store_true")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("--node", required=True)
    pair = commands.add_parser("pair")
    pair.add_argument("--origin", required=True)
    pair.add_argument("--bind", required=True)
    pair.add_argument("--ticket-output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.action == "join":
        from receiver_bootstrap import main as receive

        return receive(["join", "--installed"])
    try:
        if args.action == "reconnect-candidates":
            emit("reconnect_candidates", addresses=reconnect_candidates(discovery_client(), args.source))
            return 0
        if args.action == "devices-inventory":
            from professional_inventory import local_inventory

            emit("inventory", **local_inventory(inventory_state(), dhcp_only=args.dhcp_only))
            return 0
        if args.action in {"devices-window", "devices-list", "devices-discover"}:
            from professional_pair_window import device_rows, show_devices

            discovery = discovery_client()
            if args.action == "devices-window":
                from professional_inventory import ActiveArpPreferences, active_arp, arp_links, local_inventory

                def inventory():
                    result = local_inventory(discovery.state)
                    return {**result, "links": arp_links()}

                result = show_devices(discovery, device_controller_active, nearby_devices, inventory,
                                      active_arp, ActiveArpPreferences(discovery.state))
                emit("device_window", **result)
            elif args.action == "devices-discover":
                emit("candidates", **nearby_devices(discovery))
            else:
                active = device_controller_active(discovery)
                try:
                    devices = device_rows(discovery.read_snapshot())
                except (OSError, ValueError, KeyError, TypeError):
                    devices = None
                emit("devices", controller_active=active, registry_available=devices is not None,
                     devices=devices or [])
            return 0
        if args.action == "collect-tickets":
            from asyncio import run
            from professional_group import collect_group

            catalog = nodes.registry_path(desktop=True)
            cancelled = _cancel_on_input() if args.cancel_stdin else None
            return 0 if run(collect_group(catalog, args.controller, args.ticket_output, emit,
                                          cancelled=cancelled)) else 1
        if args.action == "serve-ticket":
            serve_ticket(args.initiator)
            return 0
        if args.action in {"join-preview", "pack-tickets"}:
            from professional_handoff import MAX_BODY, decode, join_tickets, pack_tickets

            if args.action == "pack-tickets":
                pack_tickets(args.tickets, args.output)
                emit("packed", controllers=len(args.tickets))
            else:
                tickets = join_tickets(decode(sys.stdin.buffer.read(MAX_BODY + 1)))
                emit("preview", controllers=[{key: ticket[key] for key in ("controller_id", "host")}
                                             for ticket in tickets])
            return 0
        if args.action == "revoke":
            from professional_revocation import revoke_route

            result = revoke_route(nodes.registry_path(desktop=True), args.node)
            status = result.pop("status")
            emit(status, **result)
            return 0 if status == "key_withdrawn" else 1
        from professional_handoff import ActivationPending, PairingCancelled, SESSION_SECONDS, pair_core

        catalog = nodes.registry_path(desktop=True)
        registry = nodes.snapshot(catalog)["registry"]
        professional.require(registry is not None, "Configura il catalogo Core locale prima di aggiungere un nodo.")
        origin = professional.identity(registry["local"])
        release = core_release(Path(__file__).resolve().parents[1])
        pin = professional.manifest_digest(release)
        if args.action == "options":
            try:
                networks = selectable_networks(discovery_client())
            except (OSError, ValueError, KeyError, TypeError):
                networks = []
            emit("options", origin=origin, **ticket_options(catalog, registry, release, pin, networks))
            return 0
        discovery = discovery_client()
        networks = selectable_networks(discovery)
        professional.require(args.bind in {row["address"] for row in networks},
                             "La rete selezionata non è più disponibile sul controller.")
        if args.action == "configure-ticket-provider":
            professional.verify_runtime_artifact(release, pin)
            entrypoint = Path(__file__).resolve()
            settings = {"catalog": str(catalog), "origin": origin, "release": str(release), "pin": pin,
                        "python": str(Path(sys.executable).absolute()), "bind": args.bind,
                        "entrypoint_sha256": sha256(entrypoint.read_bytes()).hexdigest(),
                        "discovery_python": str(discovery.python), "discovery_state": str(discovery.state)}
            configure_ticket_provider(settings, args.initiator)
            emit("configured", controller={"id": origin, "label": nodes.validate(registry).get(origin).label})
            return 0
        professional.require(args.origin == origin, "Il catalogo Core è cambiato. Riapri la finestra di associazione.")
        target = args.ticket_output
        professional.require(target.is_absolute() and ".." not in target.parts and not os.path.lexists(target),
                             "Scegli un nuovo file di ticket su un volume che supporta permessi privati.")
        storage._directory(target.parent)
        cancelled = _cancel_on_input()
        options = _pair_options(catalog, origin, release, pin, args.bind, target)

        def update(state):
            emit(state, expires_in=SESSION_SECONDS) if state == "ticket" else emit(state)

        try:
            result = pair_core(discovery, options, expected_origin=origin, notify=update, cancelled=cancelled)
        except ActivationPending:
            emit("activation_pending")
            return 0
        except PairingCancelled:
            emit("cancelled")
            return 0
        emit("active", node=professional.identity(result["node_info"]["node_id"]))
        return 0
    except (OSError, ValueError, KeyError, TypeError, ImportError) as error:
        emit("failed", message=str(error))
        return 1
    except Exception:
        emit("failed", message="Il runtime locale non ha potuto completare l’associazione.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
