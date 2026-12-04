# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exchange Core public setup data in one authenticated Discovery association."""

import base64
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hmac import compare_digest
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread, Timer
from time import monotonic, sleep
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import local_process
import node_enrollment
import nodes
import professional
import professional_activation
import transfer_storage
from professional import require


VERSION = 1
MAX_BODY = 32768
SESSION_SECONDS = 180
GROUP_FORMAT = "vincula-core-group-ticket"
MAX_GROUP_CONTROLLERS = 16


class PairingCancelled(Exception):
    """The local operator ended the wait for an association."""


class ActivationPending(ValueError):
    """The accepted offer is saved for controller recovery."""


@dataclass(frozen=True)
class DiscoveryPeer:
    controller_id: str
    node_id: str
    address: str


def decode(raw):
    require(0 < len(raw) <= MAX_BODY, "The Core handoff document exceeds its bound.")
    return json.loads(raw, object_pairs_hook=professional._unique_manifest_keys)


def fields(value, names):
    require(isinstance(value, dict) and value.keys() == names, "Invalid Core handoff fields.")


def offer(value):
    fields(value, {"state_id", "invitation"})
    state_id = value["state_id"]
    require(isinstance(state_id, str) and str(UUID(state_id)) == state_id, "Invalid Core state UUID.")
    return {"state_id": state_id, "invitation": node_enrollment.validate_invitation(value["invitation"])}


def _handoff_address(host):
    require(isinstance(host, str) and "%" not in host, "Invalid Core handoff host.")
    try:
        address = ip_address(host)
    except ValueError:
        raise ValueError("Invalid Core handoff host.") from None
    target = getattr(address, "ipv4_mapped", None) or address
    require(not target.is_unspecified and not target.is_multicast and str(target) != "255.255.255.255",
            "The Core handoff requires a unicast IP address.")
    return address


def validate_ticket(value):
    fields(value, {"version", "host", "port", "certificate", "token", "session_id", "controller_id", "d9"})
    require(type(value["version"]) is int and value["version"] == VERSION, "Unsupported Core handoff version.")
    address = _handoff_address(value["host"])
    require(str(address) == value["host"], "Use a canonical Core handoff IP address.")
    require(type(value["port"]) is int and 1 <= value["port"] <= 65535, "Invalid Core handoff port.")
    professional.identity(value["session_id"])
    controller = professional.identity(value["controller_id"])
    code = professional.CODE.fullmatch(value["d9"]) if isinstance(value["d9"], str) else None
    require(code is not None and code.group(1) == UUID(controller).hex, "The D9 identity differs from the ticket.")
    require(isinstance(value["token"], str) and professional.DIGEST.fullmatch(value["token"]),
            "Invalid Core handoff token.")
    encoded = value["certificate"]
    require(isinstance(encoded, str) and 1 <= len(encoded) <= 4096, "Invalid Core handoff certificate.")
    certificate = base64.b64decode(encoded, validate=True)
    declared = x509.load_der_x509_certificate(certificate)
    try:
        addresses = declared.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise ValueError("The Core handoff certificate has no IP identity.") from None
    require(addresses.get_values_for_type(x509.IPAddress) == [address], "The certificate belongs to another IP.")
    return dict(value)


def join_tickets(value):
    """Validate all the tickets named by one owner consent before setup."""
    if not isinstance(value, dict) or value.get("format") != GROUP_FORMAT:
        return [validate_ticket(value)]
    fields(value, {"format", "version", "tickets"})
    require(type(value["version"]) is int and value["version"] == VERSION, "Unsupported Core group ticket version.")
    tickets = value["tickets"]
    require(type(tickets) is list and 2 <= len(tickets) <= MAX_GROUP_CONTROLLERS,
            "Select at least two distinct Core controllers and at most sixteen.")
    verified = [validate_ticket(ticket) for ticket in tickets]
    require(len({ticket["controller_id"] for ticket in verified}) == len(verified)
            and len({ticket["session_id"] for ticket in verified}) == len(verified),
            "A Core group ticket must list each controller and pairing session once.")
    return verified


def pack_tickets(paths, destination):
    """Publish a bounded owner-private bundle of already issued tickets."""
    require(2 <= len(paths) <= MAX_GROUP_CONTROLLERS, "Select at least two Core tickets and at most sixteen.")
    documents = []
    for path in paths:
        with transfer_storage._open(path, private=True) as stream:
            documents.append(decode(stream.read(MAX_BODY + 1)))
    publish_group(documents, destination)


def publish_group(tickets, destination):
    group = {"format": GROUP_FORMAT, "version": VERSION, "tickets": tickets}
    join_tickets(group)
    raw = json.dumps(group, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    require(len(raw) <= MAX_BODY, "The Core group ticket exceeds its bound.")
    destination = Path(destination).absolute()
    transfer_storage._directory(destination.parent)
    stage = destination.with_name(".group-ticket-" + uuid4().hex)
    try:
        with transfer_storage._open(stage, create=True, write=True, private=True) as stream:
            identity = os.fstat(stream.fileno())
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        transfer_storage.publish_new(stage, destination)
        return identity
    finally:
        stage.unlink(missing_ok=True)


def tls_context(address, folder):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Vincula Core pairing")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(minutes=10))
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False)
                   .sign(key, hashes.SHA256()))
    path = folder / "certificate.pem"
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private = folder / "private.pem"
    with transfer_storage._open(private, create=True, write=True, private=True) as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(path, private)
    return context, base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode("ascii")


class Exchange:
    """One D9 association and at most one immutable receiver offer."""

    def __init__(self, discovery, association, origin, public_key, release, approved_digest, token, deadline,
                 cancelled=None, save_offer=None):
        self.discovery = discovery
        self.association = association
        self.origin = professional.identity(origin)
        key = node_enrollment.ed25519_public_key(public_key)
        self.public = f"ssh-ed25519 {key['key']}"
        self.release = release
        self.approved_digest = approved_digest
        self.token = token
        self.deadline = deadline
        self.cancelled = cancelled
        self.save_offer = save_offer
        self.ready = Event()
        self.receiver = None

    def accept(self, action, value):
        fields(value, {"session_id", "node_id"} | ({"receiver_offer"} if action == "/offer" else set()))
        session = professional.identity(value["session_id"])
        node = professional.identity(value["node_id"])
        require(session == self.association["session_id"] and monotonic() < self.deadline, "The handoff expired.")
        paired = self.discovery.pairing("status", session)
        require(paired["state"] == "associated" and paired["controller_id"] == self.association["controller_id"]
                and paired["node_id"] == node, "This node has not completed this Discovery association.")
        require(self.cancelled is None or not self.cancelled.is_set(), "The controller stopped waiting.")
        if action == "/controller":
            return {"origin_id": self.origin, "public_key": self.public, "profile": "full",
                    "release": self.release, "artifact_sha256": self.approved_digest}
        candidate = {"node_id": node, **offer(value["receiver_offer"])}
        require(self.receiver is None or self.receiver == candidate, "The accepted receiver offer differs.")
        if self.receiver is None:
            if self.save_offer is not None:
                self.save_offer(self, candidate)
            self.receiver = candidate
        self.ready.set()
        return {"accepted": True}

    def wait(self):
        while not self.ready.is_set():
            if self.cancelled is not None and self.cancelled.is_set():
                raise PairingCancelled()
            remaining = self.deadline - monotonic()
            require(remaining > 0, "The receiver offer did not arrive.")
            self.ready.wait(remaining if self.cancelled is None else min(remaining, .2))
        return self.receiver


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        exchange = self.server.exchange
        bearer = self.headers.get_all("Authorization", [])
        if (len(bearer) != 1 or not bearer[0].isascii()
                or not compare_digest(bearer[0], "Bearer " + exchange.token)):
            self.send_error(403)
            return
        try:
            length = self.headers.get_all("Content-Length", [])
            require(self.path in ("/controller", "/offer") and len(length) == 1
                    and length[0].isascii() and length[0].isdecimal() and len(length[0]) <= 5
                    and 0 < int(length[0]) <= MAX_BODY and self.headers.get("Transfer-Encoding") is None
                    and self.headers.get("Content-Type") == "application/json", "Invalid handoff request.")
            raw = self.rfile.read(int(length[0]))
            require(len(raw) == int(length[0]), "Incomplete handoff request.")
            result = exchange.accept(self.path, decode(raw))
        except (ValueError, KeyError, TypeError, RecursionError, OSError):
            self.send_error(409)
            return
        packet = json.dumps(result, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(packet)))
        self.end_headers()
        self.wfile.write(packet)


@contextmanager
def listen(discovery, bind, origin_id, public_key, release, approved_digest, *, cancelled=None, save_offer=None):
    address = _handoff_address(bind)
    require(address.version == 4, "Select an IPv4 address advertised by Discovery for the Core handoff.")
    require(professional.RELEASE.fullmatch(release) and professional.DIGEST.fullmatch(approved_digest),
            "Specify the approved Core release and digest.")
    professional.identity(origin_id)
    node_enrollment.ed25519_public_key(public_key)
    with TemporaryDirectory(prefix="vincula-core-handoff-") as directory:
        context, certificate = tls_context(address, Path(directory))

        class Server(HTTPServer):
            def get_request(self):
                client, remote = super().get_request()
                client.settimeout(4)
                try:
                    return context.wrap_socket(client, server_side=True), remote
                except OSError:
                    client.close()
                    raise

            def handle_error(self, _request, _address):
                pass

            def process_request(self, connection, address):
                # Bound the lifetime of a peer that trickles headers or a body.
                timer = Timer(20, self.shutdown_request, (connection,))
                timer.daemon = True
                timer.start()
                try:
                    super().process_request(connection, address)
                finally:
                    timer.cancel()

        with Server((str(address), 0), Handler) as server:
            association = discovery.pairing("start")
            token = secrets.token_hex(32)
            exchange = Exchange(discovery, association, origin_id, public_key, release, approved_digest,
                                token, monotonic() + SESSION_SECONDS, cancelled, save_offer)
            server.exchange = exchange
            ticket = {"version": VERSION, "host": str(address), "port": server.server_port, "certificate": certificate,
                      "token": token, "d9": association["activation"]["qr_text"],
                      "session_id": association["session_id"], "controller_id": association["controller_id"]}
            thread = Thread(target=server.serve_forever, name="vincula-core-handoff")
            thread.start()
            try:
                yield ticket, exchange
            finally:
                server.shutdown()
                thread.join()
                if exchange.receiver is None:
                    with suppress(OSError, ValueError):
                        current = discovery.pairing("status", ticket["session_id"])
                        if current["state"] in ("waiting", "awaiting_proof"):
                            discovery.pairing("cancel", ticket["session_id"])


@contextmanager
def pinned_connection(ticket, peer):
    ticket = validate_ticket(ticket)
    require(peer.controller_id == ticket["controller_id"] and peer.address == ticket["host"],
            "The authenticated Discovery peer differs from the Core ticket.")
    certificate = base64.b64decode(ticket["certificate"], validate=True)
    context = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(certificate))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with closing(HTTPSConnection(peer.address, ticket["port"], timeout=20, context=context)) as connection:
        connection.connect()
        require(compare_digest(connection.sock.getpeercert(binary_form=True), certificate),
                "The Core pairing certificate differs from the ticket.")
        yield connection


def request(ticket, action, peer, **extra):
    ticket = validate_ticket(ticket)
    require(action in ("/controller", "/offer"), "Unknown Core handoff operation.")
    fields(extra, {"receiver_offer"} if action == "/offer" else set())
    value = {"session_id": ticket["session_id"], "node_id": professional.identity(peer.node_id), **extra}
    packet = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    require(len(packet) <= MAX_BODY, "Core handoff request exceeds its bound.")
    with pinned_connection(ticket, peer) as connection:
        connection.request("POST", action, packet,
                           {"Authorization": "Bearer " + ticket["token"], "Content-Type": "application/json"})
        with connection.getresponse() as response:
            require(response.status == 200 and response.getheader("Content-Type") == "application/json",
                    "The controller rejected the Core handoff.")
            return decode(response.read(MAX_BODY + 1))


def prepare_discovery_directory(state):
    if sys.platform == "win32" and not state.exists():
        # A scheduler task with a filtered token needs the account's own SID.
        # Creating the directory from an elevated process can otherwise bind it
        # to Administrators alone.
        transfer_storage._directory(state, create=True, private=True)


def join_discovery(ticket, python, state, *, loopback=False):
    ticket = validate_ticket(ticket)
    require(_handoff_address(ticket["host"]).version == 4,
            "Select an IPv4 address advertised by Discovery for the Core handoff.")
    state = Path(state).resolve()
    prepare_discovery_directory(state)
    helper = Path(__file__).with_name("discovery_handoff_peer.py").resolve()
    command = [str(python), "-I", "-B", str(helper), str(state)]
    if loopback:
        command.append("--loopback")
    payload = json.dumps([ticket["host"], ticket["d9"]], ensure_ascii=True).encode("ascii")
    result = subprocess.run(command, input=payload,
                            capture_output=True, timeout=30,
                            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    require(result.returncode == 0, "Discovery did not authenticate the controller at the approved address.")
    joined = decode(result.stdout)
    fields(joined, {"controller_id", "node_id", "address"})
    require(joined["controller_id"] == ticket["controller_id"] and joined["address"] == ticket["host"],
            "Discovery returned a different controller or address.")
    return DiscoveryPeer(joined["controller_id"], professional.identity(joined["node_id"]), joined["address"])


def start_presence(python, state, *, loopback=False):
    """Keep the approved node present via Discovery's owner-level launcher."""
    windows = sys.platform == "win32"
    running = "running" if windows else "active"
    options = ["--role=node", f"--state-dir={state}"]
    errors = (OSError, ValueError, subprocess.SubprocessError, local_process.CleanupUnconfirmed)

    def call(executable, operation, *, timeout):
        argv = [str(executable), "-I", "-B", "-m", "vincula_discovery", "service", operation, *options]
        if loopback and operation == "install":
            argv.append("--loopback")
        return local_process.capture(argv, timeout=timeout, max_output=MAX_BODY)

    def observe():
        try:
            data = decode(call(python, "status", timeout=5))
            if isinstance(data, dict):
                return data.get("launcher"), data.get("status")
        except errors:
            pass
        return None, None

    launcher, presence = observe()
    if presence == "authorization_failed":
        return "authorization_failed"
    if launcher == running and presence == "registered":
        return "registered"
    install_sent = False
    if launcher != running:
        # A Windows logon task should run the GUI-subsystem interpreter, without
        # allocating a console window. The status command still uses Python.exe.
        executable = python.with_name("pythonw.exe") if windows else python
        if not executable.is_file():
            return "unavailable"
        try:
            call(executable, "install", timeout=22)
            install_sent = True
        except errors:
            # The platform may have accepted the task before the CLI timed out.
            # Reconcile the original profile status before reporting the result.
            pass

    deadline = monotonic() + 8
    while True:
        launcher, presence = observe()
        if presence == "authorization_failed":
            return "authorization_failed"
        if launcher == running and presence == "registered":
            return "registered"
        if monotonic() >= deadline or (launcher != running and not install_sent):
            return "starting" if launcher in {running, "activating"} else "unavailable"
        sleep(.25)


def pair_core(discovery, args, *, expected_origin=None, notify=lambda _state: None, cancelled=None):
    """Run the controller side of a Core association from its existing catalog."""
    catalog = Path(args.registry).resolve()
    before = nodes.snapshot(catalog)["registry"]
    require(before is not None, "Prepare the local Core catalog before adding a node.")
    require(expected_origin in (None, before["local"]), "The selected Core identity changed.")
    connection = {"identity_file": args.identity_file}
    if args.identity_agent is not None:
        connection["identity_agent"] = args.identity_agent
    connection = node_enrollment._connection(connection)
    release_directory = Path(args.release_dir).resolve()
    professional.verify_runtime_artifact(release_directory, args.approved_sha256)
    with transfer_storage._open(Path(args.controller_public_key)) as stream:
        public = stream.read(8193)
    require(len(public) <= 8192, "Supply one bounded controller public key.")
    line = public.decode("utf-8").removesuffix("\n").removesuffix("\r")
    ticket_path = Path(args.ticket_output).absolute()
    transfer_storage._directory(ticket_path.parent)
    if cancelled is not None and cancelled.is_set():
        raise PairingCancelled()
    def save_offer(exchange, receiver):
        professional_activation.prepare(
            catalog, exchange, receiver, connection, release_directory, args.endpoint_index)

    with listen(discovery, args.bind, before["local"], line, args.release, args.approved_sha256,
                cancelled=cancelled, save_offer=save_offer) as (ticket, exchange):
        stage = ticket_path.with_name(".core-ticket-" + uuid4().hex)
        try:
            with transfer_storage._open(stage, create=True, write=True, private=True) as stream:
                original = os.fstat(stream.fileno())
                stream.write(json.dumps(ticket, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n")
            transfer_storage.publish_new(stage, ticket_path)
            try:
                notify("ticket")
                exchange.wait()
            finally:
                with suppress(FileNotFoundError):
                    if os.path.samestat(original, ticket_path.lstat()):
                        ticket_path.unlink()
            notify("verifying")
            try:
                result = professional_activation.activate(catalog, ticket["session_id"])
            except professional_activation.RECOVERABLE as error:
                raise ActivationPending(
                    "The accepted offer is saved. MCP will retry activation with the same catalog."
                ) from error
            require(result["status"] == "active", "The Professional association was revoked.")
            return result
        finally:
            stage.unlink(missing_ok=True)
