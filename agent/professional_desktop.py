# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Local desktop entry point for one Professional Core association."""

import argparse
from importlib.util import find_spec
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import shutil
import sys
from threading import Event, Thread
from types import SimpleNamespace
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import discovery_bridge
import nodes
import professional
import transfer_storage as storage


def discovery_client(python=None, state=None):
    default_state = discovery_bridge._state_directory()
    state = Path(state or os.environ.get("VINCULA_DISCOVERY_STATE") or default_state)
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("options")
    commands.add_parser("join")
    commands.add_parser("join-preview")
    bundle = commands.add_parser("pack-tickets")
    bundle.add_argument("--output", type=Path, required=True)
    bundle.add_argument("tickets", type=Path, nargs="+")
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
        discovery = discovery_client()
        networks = selectable_networks(discovery)
        if args.action == "options":
            emit("options", origin=origin, networks=networks)
            return 0
        professional.require(args.origin == origin, "Il catalogo Core è cambiato. Riapri la finestra di associazione.")
        professional.require(args.bind in {row["address"] for row in networks},
                             "La rete selezionata non è più disponibile sul controller.")
        target = args.ticket_output
        professional.require(target.is_absolute() and ".." not in target.parts and not os.path.lexists(target),
                             "Scegli un nuovo file di ticket su un volume che supporta permessi privati.")
        storage._directory(target.parent)
        cancelled = Event()

        def watch_input():
            sys.stdin.buffer.raw.read(1)  # EOF or the cancel byte from the desktop.
            cancelled.set()

        Thread(target=watch_input, daemon=True).start()
        private, public = controller_identity(catalog.parent / "professional-identity", origin)
        options = SimpleNamespace(registry=str(catalog), bind=args.bind, identity_file=str(private),
                                  identity_agent=None, controller_public_key=str(public),
                                  release="core-" + pin[:12], approved_sha256=pin, release_dir=str(release),
                                  ticket_output=str(target), endpoint_index=0)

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
