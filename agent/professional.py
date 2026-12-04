# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Core-side local consumer of the Vincula Discovery Professional contract."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
from uuid import UUID, uuid4

import local_process

VERSION = 1
PAIR = "vincula.discovery.pairing"
CORE = "vincula.discovery.core"
PROVISION = "vincula.discovery.provisioning"
CODE = re.compile(r"VD9\.([a-f0-9]{32})\.[a-f0-9]{64}\.[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[a-f0-9]{64}")
PAIR_STATES = {"waiting", "awaiting_proof", "associated", "expired", "cancelled", "revoked"}
MAX_NODES = 4096
MIRROR_ID = 0x56435052
RELEASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}")
MAX_MANIFEST = 1024 * 1024
ACTIONS = {
    "interfaces": set(),
    "core-pair-start": {"session-id"},
    "core-pair-status": {"session-id"},
    "core-pair-cancel": {"session-id"},
    "core-nodes": {"node", "after"},
    "core-events": {"after", "stream"},
    "core-provision-prepare": {"node", "audience", "release", "sha256"},
    "core-provision-consume": {"node", "audience", "release", "sha256", "grant", "operation-id"},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(value):
    require(isinstance(value, str) and len(value) == 36, "A canonical Discovery UUID is required.")
    identifier = UUID(value)
    require(str(identifier) == value and identifier.version == 4, "A canonical UUID v4 is required.")
    return value


def envelope(data, contract):
    require(isinstance(data, dict) and data.get("contract") == contract
            and type(data.get("schema_version")) is int and data["schema_version"] == VERSION,
            "Unsupported Discovery contract.")
    identity(data.get("controller_id"))
    return data


MANIFEST_NAME = "_release-manifest.json"
RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                  *(f"LPT{i}" for i in range(1, 10))}


def _manifest_bytes(root):
    path = root / MANIFEST_NAME
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and not getattr(before, "st_file_attributes", 0) & 0x400,
            "The release manifest must be a regular file.")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as source:
        require(os.path.samestat(before, os.fstat(source.fileno())), "The release manifest changed while being opened.")
        data = source.read(MAX_MANIFEST + 1)
    require(len(data) <= MAX_MANIFEST, "The release manifest exceeds the supported size.")
    return data


def manifest_digest(release_directory):
    selected = Path(release_directory).resolve(strict=True)
    require(selected.is_dir(), "Select the approved release directory.")
    return sha256(_manifest_bytes(selected)).hexdigest()


def _unique_manifest_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate release manifest key.")
        result[key] = value
    return result


def _release_parts(name):
    require(isinstance(name, str) and name and name.isprintable()
            and not any(char in name for char in r'\:<>"|?*'), "Noncanonical release file path.")
    parts = name.split("/")
    require(all(part not in ("", ".", "..") and part[-1] not in (".", " ")
                and part.split(".")[0].upper() not in RESERVED_NAMES for part in parts)
            and name.casefold() != MANIFEST_NAME.casefold(), "Noncanonical release file path.")
    return parts


def _verify_release_file(root, parts, digest):
    path = root
    for part in parts:
        path = path / part
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "Release file paths cannot contain links or reparse points.")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Release payload must be a regular unlinked file.")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as source:
        opened = os.fstat(source.fileno())
        require(os.path.samestat(before, opened) and stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1,
                "Release payload changed while opening.")
        hasher = sha256()
        while chunk := source.read(1024 * 1024):
            hasher.update(chunk)
        after = os.fstat(source.fileno())
    require((opened.st_size, opened.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
            and os.path.samestat(after, path.lstat()) and hasher.hexdigest() == digest,
            "Release payload does not match the approved manifest.")


def verify_runtime_artifact(release_directory, approved_digest):
    """Observe payload integrity; an installer must reverify its staged copy."""
    root = Path(release_directory).resolve(strict=True)
    raw = _manifest_bytes(root)
    require(sha256(raw).hexdigest() == approved_digest, "Runtime manifest does not match the approved hash.")
    manifest = json.loads(raw, object_pairs_hook=_unique_manifest_keys)
    files = manifest.get("files") if isinstance(manifest, dict) else None
    require(isinstance(files, dict) and 0 < len(files) <= 10000, "A bounded nonempty release file manifest is required.")
    seen = set()
    for name, entry in files.items():
        parts = _release_parts(name)
        require(name.casefold() not in seen, "Release file paths must not alias by case.")
        seen.add(name.casefold())
        digest = entry.get("sha256") if isinstance(entry, dict) else None
        require(isinstance(digest, str) and DIGEST.fullmatch(digest), "Release file SHA-256 is required.")
        _verify_release_file(root, parts, digest)
    require(manifest_digest(root) == approved_digest, "Runtime manifest changed during verification.")
    return {"artifact_sha256": approved_digest, "verified_files": len(files)}


class Discovery:
    def __init__(self, python, controller_state):
        # A POSIX venv executable can be a symlink. Python must see its original path.
        self.python = Path(python).absolute()
        self.state = Path(controller_state).resolve()
        require(self.python.is_file(), "Select the Python environment with Vincula Discovery installed.")

    def call(self, command, **options):
        require(command in ACTIONS and options.keys() <= ACTIONS[command], "Unsupported local Discovery operation.")
        # Values are bound to their named options, even when a value begins with a hyphen.
        args = [f"--{name}={value}" for name, value in options.items()]
        argv = [str(self.python), "-I", "-X", "utf8", "-m", "vincula_discovery", command]
        if command != "interfaces":
            argv.append(f"--state-dir={self.state}")
        argv.extend(args)
        try:
            output = local_process.capture(argv, timeout=15, max_output=4 * 1024 * 1024)
        except (OSError, TimeoutError, subprocess.SubprocessError, local_process.CleanupUnconfirmed):
            raise ValueError("Discovery rejected the operation or is unavailable.") from None
        return json.loads(output)

    def pairing(self, action, session=None):
        session = identity(session or str(uuid4()))
        data = envelope(self.call("core-pair-" + action, **{"session-id": session}), PAIR)
        require(data.get("session_id") == session and data.get("state") in PAIR_STATES,
                "Discovery returned a different pairing session.")
        state = data["state"]
        if state in ("associated", "revoked"):
            identity(data.get("node_id"))
        else:
            require(data.get("node_id") is None, "Discovery returned an unconfirmed identity.")
        if action == "start":
            activation = data.get("activation")
            require(state == "waiting" and isinstance(activation, dict)
                    and activation.get("format") == "vincula-vd9", "Discovery did not open a D9 session.")
            code = activation.get("qr_text")
            match = CODE.fullmatch(code) if isinstance(code, str) else None
            require(match is not None and UUID(data["controller_id"]).hex == match.group(1),
                    "The activation code belongs to a different controller.")
        else:
            require("activation" not in data, "Discovery unexpectedly returned a pairing secret.")
        return data

    def node(self, node_id):
        data = envelope(self.call("core-nodes", node=identity(node_id)), CORE)
        rows = data.get("nodes")
        require(isinstance(rows, list) and len(rows) == 1 and rows[0].get("node_id") == node_id,
                "Discovery did not return the selected identity.")
        require(rows[0].get("authorization") in ("associated", "revoked"), "Unknown Discovery authorization.")
        endpoint = rows[0].get("endpoint")
        require(endpoint is None or isinstance(endpoint, dict) and endpoint.get("usable_for_execution") is False,
                "Discovery endpoint is outside its presence contract.")
        return {**data, "node": rows[0]}

    def read_snapshot(self):
        nodes, after, key = [], None, None
        while True:
            data = envelope(self.call("core-nodes", **({"after": after} if after else {})), CORE)
            position = (data["controller_id"], data["stream_id"], data["cursor"])
            require(key in (None, position), "Discovery changed during pagination. Retry synchronization.")
            nodes.extend(data["nodes"])
            key = position
            require(len(nodes) <= MAX_NODES, "Discovery snapshot exceeds the Core limit.")
            cursor = data["next_after"]
            if cursor is None:
                return {**data, "nodes": nodes}
            require(identity(cursor) > (after or ""), "Discovery returned an invalid page cursor.")
            after = cursor

    def synchronization(self, stream=None, after=0, controller=None):
        if not stream or not controller:
            return {"mode": "snapshot", **self.read_snapshot()}
        identity(stream)
        identity(controller)
        data = envelope(self.call("core-events", after=after, stream=stream), CORE)
        if data["reset_required"] or data["controller_id"] != controller:
            return {"mode": "snapshot", **self.read_snapshot()}
        require(data["stream_id"] == stream and data["cursor"] >= after, "Discovery event cursor went backwards.")
        events = data["events"]
        sequences = [row["sequence"] for row in events]
        require(sequences == list(range(after + 1, after + 1 + len(events)))
                and data["cursor"] == after + len(events), "Discovery returned a gap in its event stream.")
        return {"mode": "events", **data}

    def reconcile(self, previous):
        controller = previous.get("controller_id") if previous else None
        stream = previous.get("stream_id") if previous else None
        cursor = previous["cursor"] if previous else 0
        update = self.synchronization(stream, cursor, controller)
        if update["mode"] == "snapshot":
            return update
        changed = []
        while True:
            changed.extend(update["events"])
            if len(changed) > MAX_NODES:
                raise ValueError("Too many Discovery events for one mirror update. Read the stream before retrying.")
            if not update["has_more"]:
                break
            update = self.synchronization(stream, update["cursor"], controller)
            if update["mode"] == "snapshot":
                return update
        snapshot = self.read_snapshot()
        if (snapshot["controller_id"], snapshot["stream_id"]) != (controller, stream):
            return {"mode": "snapshot", **snapshot}
        require(snapshot["cursor"] >= update["cursor"], "Discovery snapshot precedes the applied event cursor.")
        return {**snapshot, "mode": "mirror", "cursor": update["cursor"], "changes": changed}

    def runtime(self, node_id, release, release_directory, approved_digest, *, grant=None, operation=None):
        require(isinstance(approved_digest, str) and DIGEST.fullmatch(approved_digest),
                "An independently approved SHA-256 is required.")
        require(isinstance(release, str) and RELEASE.fullmatch(release), "Use a canonical release version.")
        verify_runtime_artifact(release_directory, approved_digest)
        node = self.node(node_id)
        require(node["node"]["authorization"] == "associated", "The Discovery node is revoked.")
        options = {"node": node_id, "audience": "professional", "release": release, "sha256": approved_digest}
        if grant is None:
            sealed = self.call("core-provision-prepare", **options)
            proof = envelope(sealed.get("grant"), PROVISION)
            require((proof["controller_id"], proof.get("node_id"), proof.get("audience"), proof.get("release"),
                     proof.get("artifact_sha256")) ==
                    (node["controller_id"], node_id, "professional", release, approved_digest),
                    "Discovery issued a grant for different runtime inputs.")
            return sealed
        operation = identity(operation)
        receipt = envelope(self.call("core-provision-consume", **options, grant=Path(grant).resolve(strict=True),
                                     **{"operation-id": operation}), PROVISION)
        require((receipt["controller_id"], receipt.get("node_id"), receipt.get("operation_id"), receipt.get("status"),
                 receipt.get("audience"), receipt.get("release"), receipt.get("artifact_sha256")) ==
                (node["controller_id"], node_id, operation, "authorized", "professional", release, approved_digest),
                "Discovery returned a mismatched runtime decision.")
        return receipt


def update_mirror(client, path):
    path = Path(path).resolve()
    location = path.as_uri() + "?mode=rwc"
    with closing(sqlite3.connect(location, uri=True)) as db, db:
        current = db.execute("PRAGMA application_id").fetchone()[0]
        require(current == MIRROR_ID or current == 0 and
                db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is None,
                "The selected file is not a Professional mirror.")
        db.execute("BEGIN IMMEDIATE")
        current = db.execute("PRAGMA application_id").fetchone()[0]
        if current == 0:
            require(db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is None,
                    "The selected database already belongs to another application.")
            db.execute("CREATE TABLE state (slot INTEGER PRIMARY KEY CHECK(slot=1), body TEXT NOT NULL)")
            db.execute(f"PRAGMA application_id={MIRROR_ID}")
        else:
            require(current == MIRROR_ID, "The selected file is not a Professional mirror.")
        row = db.execute("SELECT body FROM state WHERE slot=1").fetchone()
        result = client.reconcile(json.loads(row[0]) if row is not None else None)
        db.execute("INSERT INTO state VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET body=excluded.body",
                   (json.dumps(result, separators=(",", ":")),))
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discovery-python", required=True)
    parser.add_argument("--controller-state", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("start", "status", "cancel"):
        command = commands.add_parser("pair-" + action)
        command.add_argument("--session", required=action != "start")
    commands.add_parser("pair-window", help="Show a local QR and follow the pairing session.")
    node = commands.add_parser("node")
    node.add_argument("--node", required=True)
    sync = commands.add_parser("sync")
    sync.add_argument("--stream")
    sync.add_argument("--after", default=0, type=int)
    sync.add_argument("--controller")
    sync.add_argument("--mirror", type=Path)
    for action in ("runtime-prepare", "runtime-authorize"):
        command = commands.add_parser(action)
        for field in ("node", "release", "release-dir", "approved-sha256"):
            command.add_argument("--" + field, required=True)
        if action == "runtime-authorize":
            command.add_argument("--grant", required=True)
            command.add_argument("--operation", required=True)
    args = parser.parse_args()
    try:
        client = Discovery(args.discovery_python, args.controller_state)
        if args.action == "pair-window":
            from professional_pair_window import show

            show(client)
            return 0
        if args.action.startswith("pair-"):
            result = client.pairing(args.action[5:], args.session)
        elif args.action == "node":
            result = client.node(args.node)
        elif args.action == "sync":
            require(0 <= args.after < 2**63, "Invalid Discovery cursor.")
            require(args.mirror is None or not (args.stream or args.after or args.controller),
                    "The mirror manages its own event cursor.")
            result = (update_mirror(client, args.mirror) if args.mirror else
                      client.synchronization(args.stream, args.after, args.controller))
        else:
            result = client.runtime(args.node, args.release, args.release_dir, args.approved_sha256,
                                    grant=getattr(args, "grant", None), operation=getattr(args, "operation", None))
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
