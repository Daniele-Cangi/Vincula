# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Local JSON API for editing the shared node and desktop registry."""

import argparse
from contextlib import contextmanager
from copy import deepcopy
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile
from time import monotonic, sleep

import node_registry
import desktop_layout


class ConflictError(ValueError):
    """The configuration changed after the caller read it."""


def desktop_catalog_selection():
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / "Vincula-Desktop/catalog.json"
    return Path.home() / ".local/share/vincula-desktop/catalog.json"


def selected_registry_path(selection=None, *, configured=True):
    """Locate the catalog without its edit mutex, including for emergency stop."""
    def absolute(path):
        return Path(os.path.abspath(path)) if sys.platform == "win32" else Path(path).resolve()

    override = os.environ.get("VINCULA_NODE_REGISTRY") if configured else None
    if override:
        return absolute(override)
    if configured and selection is not None and (selection.exists() or selection.is_symlink()):
        info = selection.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Invalid operator desktop catalog file.")
        try:
            import desktop_security
        except ModuleNotFoundError:
            raise ValueError("Update the desktop runtime to validate its selected catalog.") from None
        desktop_security.private_file(selection)
        with selection.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError("Desktop catalog selection exceeds its limit.")
        # invitation_json also rejects duplicate fields and non-finite constants;
        # this is a local selection document, never a public invitation import.
        value = invitation_json(raw.decode("utf-8"))
        if not isinstance(value, dict) or set(value) != {"registry"} or not isinstance(value["registry"], str) \
                or not Path(value["registry"]).is_absolute():
            raise ValueError("Invalid operator desktop catalog selection.")
        return absolute(value["registry"])
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local") / "Vincula"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "vincula"
    return base / "nodes.json"


@node_registry.synchronized
def registry_path(*, desktop=False):
    # Editing resolves aliases under the common mutex. Emergency stop only
    # needs the lexical Windows location returned by selected_registry_path.
    selection = desktop_catalog_selection() if desktop else None
    path = selected_registry_path(selection)
    return path.resolve() if desktop or os.environ.get("VINCULA_NODE_REGISTRY") else path


def validation_legacy():
    # Compatibility entries validate legacy_route fields. This API never executes a route.
    local = "windows" if sys.platform == "win32" else "ubuntu"
    family = {"ubuntu": "linux", "windows": "windows"}
    nodes = (node_registry.Node(name, name, family[name],
                               route=None if name == local else node_registry.Route("legacy", ()))
             for name in ("ubuntu", "windows"))
    return node_registry.Registry(local, nodes)


def validate(document):
    return node_registry.from_document(document, validation_legacy(), "NUL" if sys.platform == "win32" else "/dev/null")


@node_registry.synchronized
def snapshot(path):
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {"ok": True, "revision": None, "registry": None}
    document = json.loads(raw.decode("utf-8-sig"))
    validate(document)
    return {"ok": True, "revision": sha256(raw).hexdigest(), "registry": document}


@contextmanager
def edit_lock(path):
    with node_registry.registry_guard(), _edit_lock(path):
        yield


@contextmanager
def _edit_lock(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(str(path) + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(descriptor, "r+b") as lock:
        if os.fstat(lock.fileno()).st_size == 0:
            lock.write(b"\0")
            lock.flush()
        deadline = monotonic() + 10
        while True:
            try:
                lock.seek(0)
                if sys.platform == "win32":
                    import msvcrt
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                if monotonic() >= deadline:
                    raise TimeoutError("The node registry is busy.") from None
                sleep(0.05)
        try:
            yield
        finally:
            lock.seek(0)
            if sys.platform == "win32":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


@node_registry.synchronized
def save(path, document, *, fresh=False):
    raw = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    stage = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".nodes-", suffix=".tmp", delete=False) as file:
            stage = Path(file.name)
            file.write(raw)
            file.flush()
            os.fsync(file.fileno())
        if fresh:
            from transfer_storage import publish_new
            publish_new(stage, path)
        else:
            stage.replace(path)
    finally:
        if stage is not None:
            stage.unlink(missing_ok=True)
    return {"ok": True, "revision": sha256(raw).hexdigest(), "registry": document}


def request_fields(request, allowed, required):
    if request.keys() - (allowed | {"action", "expected_revision"}) or not required <= request.keys():
        raise ValueError("Invalid fields for the node operation.")


def add_node(document, request):
    request_fields(request, {"node", "local"}, {"node"})
    if "local" in request and type(request["local"]) is not bool:
        raise ValueError("The local flag must be a boolean.")
    node = deepcopy(request["node"])
    if not isinstance(node, dict):
        raise ValueError("Specify a node object.")
    if document is None:
        if request.get("local") is not True:
            raise ValueError("Register this computer with local=true before adding peers.")
        return {"local": node.get("id"), "nodes": [node]}
    if request.get("local"):
        raise ValueError("This registry already has a local node.")
    if any(entry["id"] == node.get("id") for entry in document["nodes"]):
        raise ValueError("The node is already registered.")
    document["nodes"].append(node)
    return document


def selected_node(document, node_id):
    for entry in document["nodes"]:
        if entry["id"] == node_id:
            return entry
    raise ValueError("Select a registered canonical node ID.")


def update_node(document, request):
    request_fields(request, {"node_id", "changes"}, {"node_id", "changes"})
    changes = request["changes"]
    if not isinstance(changes, dict) or "id" in changes:
        raise ValueError("Update node fields while preserving its ID.")
    entry = selected_node(document, request["node_id"])
    for name, value in changes.items():
        if name in {"ssh", "legacy_route"} and value is None:
            entry.pop(name, None)
        else:
            entry[name] = deepcopy(value)


def remove_node(document, request):
    request_fields(request, {"node_id"}, {"node_id"})
    node_id = request["node_id"]
    if node_id == document["local"]:
        raise ValueError("The local node cannot be removed.")
    desktop = document.get("desktop")
    if desktop and any(member["node_id"] == node_id for member in desktop["members"]):
        raise ValueError("Remove the node from the desktop group before removing its identity.")
    entry = selected_node(document, node_id)
    document["nodes"].remove(entry)


def edit_document(document, request):
    action = request["action"]
    if action == "add":
        return add_node(document, request)
    if document is None:
        raise ValueError("Register this computer before editing the registry.")
    if action == "update":
        update_node(document, request)
    elif action == "remove":
        remove_node(document, request)
    elif action == "desktop":
        request_fields(request, {"desktop"}, {"desktop"})
        if request["desktop"] is None:
            document.pop("desktop", None)
        else:
            document["desktop"] = deepcopy(request["desktop"])
    else:
        raise ValueError("Unknown node operation.")
    return document


def invitation_json(text):
    if not isinstance(text, str) or len(text.encode("utf-8")) > 32768:
        raise ValueError("The public invitation must be UTF-8 JSON up to 32 KiB.")

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate public invitation field.")
            result[key] = value
        return result

    def invalid_number(_value):
        raise ValueError("Invalid public invitation number.")

    try:
        return json.loads(text.removeprefix("\ufeff"), object_pairs_hook=unique_fields,
                          parse_constant=invalid_number)
    except RecursionError:
        raise ValueError("The public invitation is nested too deeply.") from None


def node_access_request(request, path):
    """Expose the owner-local policy switch and authenticated peer observations."""
    change = request["action"] == "access_set"
    fields = {"node_id", "expected_revision"}
    if change:
        fields |= {"mode", "expected_mode", "expected_state_id"}
    request_fields(request, fields, fields)
    if change:
        # Keep the registry stable until the local policy transaction commits.
        with edit_lock(path):
            return local_access(request, access_selection(request, path), change=True)
    before = access_selection(request, path)
    if request["node_id"] == before["registry"]["local"]:
        return local_access(request, before, change=False)
    report = node_check_request({"action": "enrollment_check", "node_id": request["node_id"],
                                 "expected_revision": before["revision"]}, path, policy_only=True)
    checks = report["node_check"]["checks"]
    policy = checks["policy"]
    mode = policy["mode"] if (checks["ssh"]["state"] == "authenticated"
                             and checks["identity"]["state"] == "match"
                             and policy["state"] == "observed") else None
    return access_reply(request, mode)


def access_selection(request, path):
    before = snapshot(path)
    if before["registry"] is None:
        raise ValueError("Registra questo computer prima di leggere la modalità di accesso.")
    if request["expected_revision"] != before["revision"]:
        raise ConflictError("Il catalogo dei nodi è cambiato.")
    selected_node(before["registry"], request["node_id"])
    return before


def access_reply(request, mode, state_id=None):
    return {"ok": True, "access": {"node_id": request["node_id"], "revision": request["expected_revision"],
                                   "mode": mode, "state_id": state_id}}


def local_access(request, before, *, change):
    if request["node_id"] != before["registry"]["local"]:
        raise ValueError("Puoi cambiare la modalità solo su questo dispositivo.")
    if change and any(request[key] not in ("ask", "full") for key in ("mode", "expected_mode")):
        raise ValueError("Scegli Ask o Full.")
    import sqlite3
    try:
        import jobs
    except ImportError:
        raise ValueError("Aggiorna il runtime Vincula per gestire l’accesso agente.") from None
    try:
        with jobs.transaction(read_only=not change) as db:
            state_id = jobs.resource_policy.state_id(db)
            mode = jobs.mode(db)
            if mode not in ("ask", "full"):
                raise ValueError("La modalità di accesso locale non è valida.")
            if change:
                if (state_id, mode) != (request["expected_state_id"], request["expected_mode"]):
                    raise ConflictError("La modalità o lo stato Core sono cambiati.")
                jobs.set_mode(db, request["mode"])
                mode = request["mode"]
    except sqlite3.Error:
        raise ValueError("La modalità di accesso locale non è disponibile. Aggiorna e riprova.") from None
    return access_reply(request, mode, state_id)


def node_check_request(request, path, *, policy_only=False):
    request_fields(request, {"node_id"}, {"node_id", "expected_revision"})
    try:
        import node_enrollment
        import node_probe
    except ModuleNotFoundError:
        raise ValueError("The node-check runtime is incomplete. Update Vincula before checking nodes.") from None
    selection = {"node_id": request["node_id"], "expected_revision": request["expected_revision"]}
    if policy_only:
        selection["policy_only"] = True
    try:
        return node_probe.check_node(path, **selection)
    except node_enrollment.EnrollmentConflict as error:
        raise ConflictError(str(error)) from None


def enrollment_request(request, path):
    try:
        import node_enrollment
    except ModuleNotFoundError:
        raise ValueError("The enrollment runtime is incomplete. Update Vincula before importing invitations.") from None
    action = request["action"]
    if action == "enrollment_preview":
        request_fields(request, {"invitation_text"}, {"invitation_text"})
        invitation = node_enrollment.validate_invitation(invitation_json(request["invitation_text"]))
        return {"ok": True, "invitation": invitation}
    if action == "enrollment_export":
        request_fields(request, {"endpoints", "public_host_key"}, {"endpoints", "public_host_key"})
        invitation = node_enrollment.create_invitation(path, request["endpoints"], request["public_host_key"])
        return {"ok": True, "invitation": invitation}
    fields = {"invitation", "expected_fingerprint", "endpoint_index", "local_connection"}
    request_fields(request, fields, fields | {"expected_revision"})
    try:
        return node_enrollment.import_invitation(
            path, request["invitation"], expected_revision=request["expected_revision"],
            expected_fingerprint=request["expected_fingerprint"], endpoint_index=request["endpoint_index"],
            local_connection=request["local_connection"])
    except node_enrollment.EnrollmentConflict as error:
        # A CLI __main__ and an imported nodes module have distinct exception classes.
        raise ConflictError(str(error)) from None


def desktop_preview_request(request, path):
    request_fields(request, {"desktop"}, set())
    before = snapshot(path)
    if "expected_revision" in request and request["expected_revision"] != before["revision"]:
        raise ConflictError("The node registry changed. Reload it before previewing this layout.")
    if before["registry"] is None:
        raise ValueError("Register this computer before configuring the desktop group.")
    candidate = deepcopy(before["registry"])
    if "desktop" in request:
        candidate["desktop"] = request["desktop"]
    before["desktop_preview"] = desktop_layout.preview(validate(candidate))
    return before


def setup_request(request, path):
    """Share the owner-local setup workflow without holding a network mutex."""
    try:
        import node_setup
        import node_enrollment
    except ModuleNotFoundError:
        raise ValueError("Update Vincula before preparing a node setup.") from None
    try:
        if request["action"] == "setup_plan":
            fields = {"operation_id", "invitation", "expected_fingerprint", "endpoint_index",
                      "local_connection", "requested_profile", "authorized_roots"}
            request_fields(request, fields, fields | {"expected_revision"})
            return node_setup.plan(path, **{key: request[key] for key in fields | {"expected_revision"}})
        fields = {"plan", "expected_plan_sha256"}
        request_fields(request, fields, fields)
        return node_setup.apply(path, plan=request["plan"], expected_plan_sha256=request["expected_plan_sha256"])
    except node_enrollment.EnrollmentConflict as error:
        raise ConflictError(str(error)) from None


def execute(request, path, *, fresh=False):
    # A network observation owns its short snapshot locks, never the outer
    # process-wide Windows mutex. Local edits retain their original guard.
    if not isinstance(request, dict) or not isinstance(request.get("action"), str):
        raise ValueError("Specify a JSON object with an action.")
    if request["action"] in {"access_get", "access_set"}:
        return node_access_request(request, Path(path))
    if request["action"] == "enrollment_check":
        return node_check_request(request, Path(path))
    if request["action"] in {"setup_plan", "setup_apply"}:
        return setup_request(request, Path(path))
    if request["action"] == "reconnect":
        from professional_revocation import reconnect

        request_fields(request, {"node_ids"}, set())
        targets = request.get("node_ids")
        if targets is not None and (not isinstance(targets, list) or len(targets) > node_registry.MAX_NODES
                                    or any(not isinstance(node, str) for node in targets)):
            raise ValueError("Invalid node selection for route recovery.")
        results = reconnect(Path(path), targets=None if targets is None else set(targets))
        groups = [f"{sum(row['state'] == state for row in results)} {label}"
                  for state, label in (("reachable", "raggiungibili"), ("reconnected", "riconnessi"),
                                       ("unreachable", "non raggiungibili"), ("manual", "con profilo SSH precedente"))
                  if any(row["state"] == state for row in results)]
        return {**snapshot(path), "reconnect": results,
                "reconnect_message": ", ".join(groups) + "." if groups else "Nessun nodo remoto nel catalogo."}
    return _execute_locked(request, Path(path), fresh=fresh)


@node_registry.synchronized
def _execute_locked(request, path, *, fresh=False):
    if not isinstance(request, dict) or not isinstance(request.get("action"), str):
        raise ValueError("Specify a JSON object with an action.")
    path = Path(path)
    if request["action"] in {"enrollment_preview", "enrollment_export", "enrollment_import"}:
        return enrollment_request(request, path)
    if request["action"] == "list":
        request_fields(request, set(), set())
        return snapshot(path)
    if request["action"] == "desktop_preview":
        return desktop_preview_request(request, path)
    if request["action"] not in {"add", "update", "remove", "desktop"}:
        raise ValueError("Unknown node operation.")
    with edit_lock(path):
        before = snapshot(path)
        if fresh and (request['action'] != 'add' or request.get('local') is not True or before['registry'] is not None):
            raise ConflictError('Fresh catalog publication requires an absent catalog and one local add.')
        if "expected_revision" in request and request["expected_revision"] != before["revision"]:
            raise ConflictError("The node registry changed. Reload it before applying this edit.")
        document = edit_document(before["registry"], request)
        registry = validate(document)
        if request["action"] == "desktop" and registry.desktop is not None:
            desktop_layout.compile_layout(registry)
        return save(path, document, fresh=True) if fresh else save(path, document)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop-catalog", action="store_true",
                        help="Use the operator-selected desktop catalog, as the group controller does.")
    arguments = parser.parse_args()
    try:
        request = json.load(sys.stdin)
        path = registry_path(desktop=True) if arguments.desktop_catalog else registry_path()
        result = execute(request, path)
    except ConflictError as error:
        result = {"ok": False, "error": {"code": "conflict", "message": str(error)}}
    except (ValueError, TypeError, KeyError, UnicodeError) as error:
        result = {"ok": False, "error": {"code": "invalid_request", "message": str(error)}}
    except OSError as error:
        result = {"ok": False, "error": {"code": "io_error", "message": str(error)}}
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
