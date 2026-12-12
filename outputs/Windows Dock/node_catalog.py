# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""JSON bridge from the desktop application to the local Vincula node runtime."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys


CORE_LAUNCHER = Path("/usr/bin/vincula-core")


class CatalogError(Exception):
    pass


def _require_runtime_features(root, enrollment, node_check, setup):
    requirements = (
        (enrollment, "node_enrollment.py", "Aggiorna il runtime Vincula: gli inviti richiedono agent/node_enrollment.py. "
                                         "Il catalogo manuale resta disponibile."),
        (node_check, "node_probe.py", "Aggiorna il runtime Vincula: la verifica del nodo richiede agent/node_probe.py. "
                                    "Il catalogo manuale resta disponibile."),
        (setup, "node_setup.py", "Aggiorna il runtime Vincula: il piano del nodo richiede agent/node_setup.py."),
    )
    for required, name, message in requirements:
        if required and not (root / "agent" / name).is_file():
            raise CatalogError(message)


def runtime_script(enrollment=False, node_check=False, setup=False):
    override = os.environ.get("VINCULA_RUNTIME")
    if override:
        roots = [Path(override)]
    else:
        app = Path(__file__).resolve().parent
        roots = [app, app.parent.parent, Path.home() / ".local/share/vincula/runtime"]
    for root in roots:
        script = root / "agent/nodes.py"
        if all((root / "agent" / name).is_file() for name in ("nodes.py", "node_registry.py", "desktop_layout.py")):
            _require_runtime_features(root, enrollment, node_check, setup)
            return script
    raise CatalogError("Runtime dei nodi incompleto. Installa nodes.py, node_registry.py e desktop_layout.py "
                       "nella cartella agent dell’app oppure imposta VINCULA_RUNTIME alla radice di Vincula.")


def _raise_runtime_error(error, action):
    if not isinstance(error, dict):
        error = {}
    if error.get("code") == "conflict":
        if action in ("access_get", "access_set"):
            raise CatalogError("La modalità o il catalogo sono cambiati. Premi «Aggiorna» e riprova.")
        if action == "enrollment_check":
            raise CatalogError("Il catalogo, la rotta o la chiave host sono cambiati. Aggiorna l’elenco e ripeti la verifica.")
        raise CatalogError("Il catalogo è cambiato. Aggiorna l’elenco e riapri il modulo prima di salvare.")
    raise CatalogError("Catalogo non aggiornato. " + str(error.get("message", "Errore del runtime.")))


def request(payload):
    interpreter = os.environ.get("VINCULA_PYTHON") or sys.executable
    action = str(payload.get("action", ""))
    setup = action in ("setup_plan", "setup_apply")
    timeout = {"enrollment_check": 75, "setup_apply": 75, "reconnect": 115}.get(action, 15)
    try:
        result = subprocess.run([interpreter, "-B", str(runtime_script(action.startswith("enrollment_") or setup,
                                action in ("enrollment_check", "setup_apply"), setup)), "--desktop-catalog"], input=json.dumps(payload),
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CatalogError(f"Il runtime non ha risposto entro {timeout} secondi. Aggiorna l’elenco per verificarne lo stato.") from None
    except OSError as error:
        raise CatalogError("Impossibile avviare il runtime dei nodi. " + str(error)) from None
    reply = _runtime_reply(result, action)
    if action in ("access_get", "access_set"):
        access = reply["access"]
        if (access["node_id"], access["revision"]) != (payload["node_id"], payload["expected_revision"]):
            raise CatalogError("La modalità ricevuta appartiene a un altro nodo o catalogo.")
    return reply


def device_window():
    state = Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local/state")) / "vincula-discovery"
    python = os.environ.get("VINCULA_DISCOVERY_PYTHON") or str(state / "runtime/bin/python")
    helper = runtime_script().with_name("professional_desktop.py")
    if not Path(python).is_file() or not helper.is_file():
        raise CatalogError("Installa il runtime Discovery con il supporto QR prima di aggiungere un dispositivo.")
    result = subprocess.run([python, "-IB", str(helper), "devices-window"], capture_output=True,
                            text=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise CatalogError("Impossibile aprire Aggiungi dispositivo. Verifica Discovery, Tk e il supporto QR.")
    try:
        reply = json.loads(result.stdout)
        if reply["state"] == "device_window" and reply["selection"] in {"closed", "pc", "join", "manual"}:
            return reply
    except (ValueError, KeyError, TypeError):
        pass
    raise CatalogError("Risposta di Aggiungi dispositivo non valida.")


def _runtime_reply(result, action):
    """Validate the action's response without changing its public error contract."""
    try:
        reply = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise CatalogError("Risposta del runtime non valida. Verifica Python e l’installazione di Vincula.") from None
    if not isinstance(reply, dict):
        raise CatalogError("Risposta del runtime non valida.")
    if reply.get("ok") is not True:
        _raise_runtime_error(reply.get("error"), action)
    if action in ("access_get", "access_set"):
        access = reply.get("access")
        complete = (isinstance(access, dict) and set(access) == {"node_id", "revision", "mode", "state_id"}
                    and access["mode"] in (None, "ask", "full")
                    and isinstance(access.get("node_id"), str) and isinstance(access.get("revision"), str)
                    and (access.get("state_id") is None
                         or isinstance(access["state_id"], str) and access["mode"] is not None))
    elif action == "setup_plan":
        complete = isinstance(reply.get("plan"), dict) and isinstance(reply.get("plan_sha256"), str)
    else:
        invitation_reply = action in ("enrollment_export", "enrollment_preview")
        complete = isinstance(reply.get("invitation"), dict) if invitation_reply else "registry" in reply and "revision" in reply
    if result.returncode or not complete:
        raise CatalogError("Risposta del runtime incompleta.")
    return reply


def _read_document(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise CatalogError("Seleziona un file regolare, senza collegamenti simbolici.")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise CatalogError(f"Il file supera il limite di {limit // 1024} KiB.")
    return data


def read_public_text(path, limit, *, host_key=False):
    """Read a bounded public document; identity file paths never pass through here."""
    source = Path(path)
    if host_key and source.suffix.lower() != ".pub":
        raise CatalogError("Seleziona esclusivamente la chiave host pubblica con estensione .pub.")
    try:
        value = _read_document(source, limit).decode("utf-8")
    except UnicodeError:
        raise CatalogError("Il file pubblico deve essere UTF-8.") from None
    if host_key and not value.startswith("ssh-ed25519 "):
        raise CatalogError("Il file selezionato non contiene una chiave SSH pubblica.")
    return value.rstrip("\r\n") if host_key else value


def professional_ticket(path):
    """Keep the approved bytes and get the public identities from Core."""
    try:
        ticket = _read_document(path, 32768)
    except OSError:
        raise CatalogError("Impossibile leggere il file del ticket.") from None
    try:
        result = subprocess.run([str(CORE_LAUNCHER), "professional", "join-preview"], input=ticket,
                                capture_output=True, timeout=15, check=True)
        document = json.loads(result.stdout)
        controllers = document["controllers"]
        if document["state"] != "preview" or not controllers:
            raise ValueError
        identities = [f'{controller["host"]} · {controller["controller_id"]}' for controller in controllers]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise CatalogError("Core non ha potuto verificare le identità nel ticket.") from None
    return ticket, identities


def join_professional(ticket):
    """Present the approved one-time ticket to the packaged local receiver."""
    try:
        result = subprocess.run([str(CORE_LAUNCHER), "join"], input=ticket, capture_output=True, timeout=240)
    except subprocess.TimeoutExpired:
        raise CatalogError("Tempo scaduto. Verifica lo stato sul controller prima di riprovare.") from None
    except OSError:
        raise CatalogError("Impossibile avviare Vincula Core. Verifica l’installazione locale.") from None
    try:
        reply = json.loads(result.stdout)
    except ValueError:
        reply = {}
    if isinstance(reply, dict) and reply.get("status") == "group_offer_results":
        submitted, controllers = reply.get("submitted"), reply.get("controllers")
        if type(submitted) is int and isinstance(controllers, list) and 0 <= submitted <= len(controllers):
            return f"{submitted} di {len(controllers)} controller hanno ricevuto i dati."
    if result.returncode:
        raise CatalogError("Associazione non confermata. Verifica il worker Full, Discovery e il listener OpenSSH.")
    if not isinstance(reply, dict) or reply.get("ok") is not True or reply.get("status") != "offer_submitted":
        raise CatalogError("Il Core non ha confermato l’invio dei dati al controller.")
    return {
        "registered": "Il controller ha ricevuto i dati. Discovery sta pubblicando la presenza.",
        "starting": "Il controller ha ricevuto i dati. Discovery si sta avviando.",
    }.get(reply.get("discovery_presence"), "Il controller ha ricevuto i dati. La presenza Discovery resta da verificare.")
