# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Authorized file operations and staging on one node.

The isolated capability runner also loads this module for folder validation.
Load binary transport dependencies only inside the paired-transfer operations.
"""

from codecs import getincrementaldecoder
from contextlib import contextmanager, suppress
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import stat
from tempfile import NamedTemporaryFile
import time
from uuid import UUID, uuid4

FILE_LIMIT = 64 * 1024 * 1024
READ_SIZE = 8 * 1024
PAGE_SIZE = 40
STAGE_PREFIX = ".vincula-import-"
LABELS = {"browse": "Sfoglia", "read": "Leggi", "export": "Invia", "import": "Ricevi"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS file_roots(alias TEXT PRIMARY KEY, directory TEXT NOT NULL, writable INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS file_requests(
    id TEXT PRIMARY KEY, operation TEXT NOT NULL, root TEXT NOT NULL, relative TEXT NOT NULL,
    offset INTEGER NOT NULL, state TEXT NOT NULL, auto INTEGER NOT NULL,
    created REAL NOT NULL, result TEXT
);
CREATE TABLE IF NOT EXISTS file_transfers(id TEXT PRIMARY KEY, plan TEXT NOT NULL);
"""


def reserved_windows_path(part):
    detector = getattr(os.path, "isreserved", None)
    if detector is not None:
        return detector(part)
    return PureWindowsPath(part).is_reserved()


def components(relative):
    if not relative:
        return []
    parts = relative.split("/")
    for part in parts:
        if (part in {"", ".", ".."} or part.endswith((" ", ".")) or part.casefold().startswith(STAGE_PREFIX)
                or any(char in '\\:<>|?*"' or ord(char) < 32 for char in part)
                or (os.name == "nt" and reserved_windows_path(part))):
            raise ValueError("Use a relative file path inside an authorized folder.")
    return parts


def regular_info(path):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError("Symbolic links and reparse points are excluded from file access.")
    return info


def root_grant(db, root, write):
    grant = db.execute("SELECT directory,writable FROM file_roots WHERE alias=?", (root,)).fetchone()
    if grant is None or (write and not grant["writable"]):
        raise ValueError("Folder is not authorized for this operation.")
    return Path(grant["directory"])


def checked_path(db, root, relative, write=False):
    parts = components(relative)
    base = root_grant(db, root, write)
    if base.resolve(strict=True) != base or not stat.S_ISDIR(regular_info(base).st_mode):
        raise ValueError("The authorized folder has changed.")
    path = base
    for pos, part in enumerate(parts):
        path /= part
        if pos == len(parts) - 1 and write and not os.path.lexists(path):
            break
        info = regular_info(path)
        if pos < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise ValueError("An intermediate path component is not a directory.")
    return path


def file_info(path):
    info = regular_info(path)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Select a regular file.")
    return info


def decide(db, key, allowed):
    result = db.execute("UPDATE file_requests SET state=?,auto=0 WHERE id=? AND state='pending'",
                        ("approved" if allowed else "denied", str(UUID(key))))
    if not result.rowcount:
        raise ValueError("File request is not awaiting approval.")


def permission_items(db):
    return db.execute("SELECT id,operation,root,relative,offset FROM file_requests WHERE state='pending' "
                      "ORDER BY created").fetchall()


def grant(db, alias, directory, writable):
    if directory is not None:
        path = Path(directory).expanduser()
        if not path.is_absolute() or not path.is_dir():
            raise ValueError("Specify an existing absolute directory path.")
        db.execute("INSERT OR REPLACE INTO file_roots VALUES(?,?,?)", (alias, str(path.resolve()), int(writable)))
    else:
        db.execute("DELETE FROM file_roots WHERE alias=?", (alias,))
    db.execute("UPDATE file_requests SET state='denied',result=NULL WHERE root=? "
               "AND (operation!='import' OR state!='completed')", (alias,))


def save_plan(db, key, plan):
    canonical = json.dumps(plan, sort_keys=True)
    db.execute("INSERT OR IGNORE INTO file_transfers VALUES(?,?)", (key, canonical))
    saved = db.execute("SELECT plan FROM file_transfers WHERE id=?", (key,)).fetchone()[0]
    if saved != canonical:
        raise ValueError("Transfer ID already used with different endpoints or expected content.")


def browse(path, offset):
    names = []
    for item in sorted(path.iterdir(), key=lambda child: child.name):
        if item.name.startswith(STAGE_PREFIX):
            continue
        with suppress(OSError, ValueError):
            components(item.name)
            info = regular_info(item)
            if stat.S_ISDIR(info.st_mode):
                names.append({"name": item.name, "kind": "directory", "size": None})
            elif stat.S_ISREG(info.st_mode):
                names.append({"name": item.name, "kind": "file", "size": info.st_size})
    end = offset + PAGE_SIZE
    return {"entries": names[offset:end], "next_offset": end if end < len(names) else None}


def read_text(path, offset):
    file_info(path)
    with path.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(READ_SIZE + 1)
    more = len(data) > READ_SIZE
    decoder = getincrementaldecoder("utf-8")("replace")
    text = decoder.decode(data[:READ_SIZE], final=not more)
    pending, _ = decoder.getstate()
    return {"text": text, "next_offset": offset + READ_SIZE - len(pending) if more else None}


def request(db, key, mode, operation_kind, root, relative, offset=0):
    operation = operation_kind
    if operation not in LABELS or (operation != "browse" and not relative):
        raise ValueError("Invalid file operation.")
    spec = (operation, root, relative, offset)
    row = db.execute("SELECT * FROM file_requests WHERE id=?", (key,)).fetchone()
    if row is None:
        components(relative)
        root_grant(db, root, write=operation == "import")
        db.execute("INSERT INTO file_requests VALUES(?,?,?,?,?,?,?,?,NULL)",
                   (key, *spec, "approved" if mode == "full" else "pending", int(mode == "full"), time.time()))
    elif tuple(row[field] for field in ("operation", "root", "relative", "offset")) != spec:
        raise ValueError("File request ID already used for another operation.")
    return status(db, key)


def get_request(db, key):
    row = db.execute("SELECT * FROM file_requests WHERE id=?", (key,)).fetchone()
    if row is None:
        raise ValueError("Unknown file request.")
    return row


def status(db, key):
    row = get_request(db, key)
    result = json.loads(row["result"]) if row["result"] else None
    state = row["state"]
    if state == "approved" and row["operation"] in {"browse", "read"}:
        path = checked_path(db, row["root"], row["relative"])
        reader = browse if row["operation"] == "browse" else read_text
        result = reader(path, row["offset"])
        state = "completed"
        db.execute("UPDATE file_requests SET state=?,result=? WHERE id=?", (state, json.dumps(result), key))
    # The public request excludes absolute paths and transfer staging metadata.
    return {"id": key, "state": state, "operation": row["operation"],
            "root": row["root"], "path": row["relative"],
            "result": result if row["operation"] in {"browse", "read"} or state == "completed" else None}


def stage_path(home, key, *, paired=False):
    base = home / "file-stage"
    directory = base / key
    if paired:
        import transfer_storage

        return transfer_storage._directory(directory, create=True) / "payload"
    for component in (base, directory):
        component.mkdir(mode=0o700, exist_ok=True)
        if not stat.S_ISDIR(regular_info(component).st_mode):
            raise ValueError("Unsafe transfer staging directory.")
    return directory / "payload"


def copy_limited(source, output):
    file_info(source)
    digest, size = sha256(), 0
    with source.open("rb") as stream:
        while block := stream.read(128 * 1024):
            size += len(block)
            if size > FILE_LIMIT:
                raise ValueError("File is larger than the 64 MiB transfer limit.")
            digest.update(block)
            if output is not None:
                output.write(block)
    return {"sha256": digest.hexdigest(), "size": size}


def approved_transfer(db, key, *, operation=None):
    row = get_request(db, key)
    allowed = {"export", "import"} if operation is None else {operation}
    if row["state"] != "approved" or row["operation"] not in allowed:
        raise ValueError("This transfer endpoint still needs authorization.")
    path = checked_path(db, row["root"], row["relative"], write=row["operation"] == "import")
    return row, path


def require_transfer_digest(receipt, expected_sha256):
    if expected_sha256 is not None and (not isinstance(receipt, dict) or receipt.get("sha256") != expected_sha256):
        raise ValueError("File content does not match the requested SHA-256.")


def stage(db, home, key, *, operation=None, expected_sha256=None):
    if expected_sha256 is not None:
        from transfer_wire import DIGEST

        if not isinstance(expected_sha256, str) or not DIGEST.fullmatch(expected_sha256):
            raise ValueError("Use a lowercase SHA-256 for the requested file content.")
    row, path = approved_transfer(db, key, operation="export" if expected_sha256 is not None else operation)
    payload = stage_path(home, key, paired=operation is not None)
    if row["operation"] == "import":
        if os.path.lexists(payload):
            file_info(payload)
        return {"path": str(payload)}
    if row["result"] and payload.is_file():
        receipt = json.loads(row["result"])
        require_transfer_digest(receipt, expected_sha256)
        return dict(receipt, path=str(payload))
    with NamedTemporaryFile(dir=payload.parent, delete=False) as output:
        scratch = Path(output.name)
        try:
            receipt = copy_limited(path, output)
            require_transfer_digest(receipt, expected_sha256)
        except BaseException:
            output.close()
            scratch.unlink(missing_ok=True)
            raise
    try:
        scratch.replace(payload)
    finally:
        scratch.unlink(missing_ok=True)
    db.execute("UPDATE file_requests SET result=? WHERE id=?", (json.dumps(receipt), key))
    return dict(receipt, path=str(payload))


def transfer_receipt(expected):
    from transfer_wire import DIGEST

    if (type(expected) is not dict or set(expected) != {"size", "sha256"}
            or type(expected["size"]) is not int or not 0 <= expected["size"] <= FILE_LIMIT
            or type(expected["sha256"]) is not str or DIGEST.fullmatch(expected["sha256"]) is None):
        raise ValueError("Invalid ordinary file transfer size or SHA-256.")
    return expected


@contextmanager
def open_stage(path, *, write=False):
    import transfer_storage

    with transfer_storage._open(path, write=write) as stream:
        if os.fstat(stream.fileno()).st_nlink != 1:
            raise ValueError("The ordinary transfer stage must be singly linked.")
        yield stream


def prepare_import(db, home, key, expected):
    import transfer_storage

    receipt = transfer_receipt(expected)
    row, _ = approved_transfer(db, key, operation="import")
    pinned = json.loads(row["result"]) if row["result"] else None
    if pinned is not None and pinned != receipt:
        raise ValueError("The approved import already has a different source receipt.")
    path = stage_path(home, key, paired=True)
    if os.path.lexists(path):
        with open_stage(path, write=True) as stream:
            if stream.seek(0, os.SEEK_END) > receipt["size"]:
                if pinned is not None:
                    raise ValueError("The staged import exceeds the approved size.")
                stream.truncate(0)
    else:
        with transfer_storage._open(path, write=True, create=True, private=True):
            pass
    db.execute("UPDATE file_requests SET result=? WHERE id=?", (json.dumps(receipt), key))
    return receipt


def stage_block(db, home, operation, request_id, offset, expected, *, payload=b""):
    """Read or retry one block of a previously prepared ordinary transfer."""
    import transfer_storage
    from transfer_wire import BLOCK_BYTES

    if operation not in {"read", "write"}:
        raise ValueError("Unknown ordinary transfer block operation.")
    writing = operation == "write"
    receipt = transfer_receipt(expected)
    if (type(offset) is not int or not 0 <= offset < receipt["size"]
            or offset % BLOCK_BYTES):
        raise ValueError("Invalid ordinary transfer block offset.")
    size = min(BLOCK_BYTES, receipt["size"] - offset)
    if len(payload) != (size if writing else 0):
        raise ValueError("Invalid ordinary transfer block length.")
    key = str(UUID(request_id))
    row, _ = approved_transfer(db, key, operation="import" if writing else "export")
    if not row["result"] or json.loads(row["result"]) != receipt:
        raise ValueError("The staged transfer does not match the original source receipt.")
    path = home / "file-stage" / key / "payload"
    transfer_storage._directory(path.parent)
    with open_stage(path, write=writing) as stream:
        existing = stream.seek(0, os.SEEK_END)
        if existing > receipt["size"] or offset > existing or (not writing and existing != receipt["size"]):
            raise ValueError("The staged file does not have the expected byte range.")
        stream.seek(offset)
        data = stream.read(size)
        if writing:
            # A disconnected sender can replay a block. Rewrite incomplete
            # data before the original full-file checksum is verified at commit.
            if data != payload:
                stream.seek(offset)
                if stream.write(payload) != size:
                    raise OSError("Incomplete ordinary transfer block write.")
        elif len(data) != size:
            raise ValueError("The staged export ended in the middle of a block.")
    return {"size": size}, b"" if writing else data


@contextmanager
def publication_file(directory):
    if os.name == "nt":
        from transfer_storage import open_windows_publication

        scratch = directory / (STAGE_PREFIX + uuid4().hex + ".tmp")
        output = open_windows_publication(scratch)
    else:
        output = NamedTemporaryFile(dir=directory, prefix=STAGE_PREFIX, delete=False)
        scratch = Path(output.name)
    try:
        with output:
            yield scratch, output
    finally:
        scratch.unlink(missing_ok=True)


def commit(db, home, key, expected):
    row = get_request(db, key)
    if row["operation"] != "import" or row["state"] not in {"approved", "completed"}:
        raise ValueError("The destination is not authorized.")
    if row["state"] == "completed":
        return json.loads(row["result"])
    if row["result"] and json.loads(row["result"]) != expected:
        raise ValueError("The approved import already has a different source receipt.")
    target = checked_path(db, row["root"], row["relative"], write=True)
    pending_link = target.parent / (STAGE_PREFIX + key)
    if os.path.lexists(target):
        # A lost reply or interruption after publication can leave the original hard link.
        if not pending_link.is_file() or not os.path.samefile(pending_link, target):
            raise ValueError("The target already exists.")
        file_info(pending_link)
        if copy_limited(target, None) != expected:
            raise ValueError("The published file no longer matches the expected checksum.")
    else:
        payload = stage_path(home, key)
        with publication_file(target.parent) as (scratch, output):
            actual = copy_limited(payload, output)
            if actual != expected:
                raise ValueError("Transfer checksum or size does not match.")
            output.flush()
            os.fsync(output.fileno())
            output.close()
            try:
                os.link(scratch, pending_link)
            except FileExistsError:
                if copy_limited(pending_link, None) != expected:
                    raise ValueError("The existing staging file does not match the checksum.")
            os.link(pending_link, target)
    db.execute("UPDATE file_requests SET state='completed',result=? WHERE id=?", (json.dumps(expected), key))
    return expected


def cleanup(db, home, key):
    row = get_request(db, key)
    if row["operation"] == "export" and row["result"] and row["state"] in {"approved", "pending"}:
        # The origin only cleans up after the destination has published the verified copy.
        db.execute("UPDATE file_requests SET state='completed' WHERE id=?", (key,))
    if row["operation"] == "import" and row["state"] == "completed":
        with suppress(OSError, ValueError):
            path = checked_path(db, row["root"], row["relative"], write=True)
            pending = path.parent / (STAGE_PREFIX + key)
            if os.path.samefile(pending, path):
                pending.unlink()
    staged = home / "file-stage" / key
    with suppress(OSError):
        (staged / "payload").unlink(missing_ok=True)
        staged.rmdir()
    return True


def dispatch(db, home, mode, operation, request_id=None, **fields):
    if operation == "roots":
        return [dict(row) for row in db.execute("SELECT alias,writable FROM file_roots ORDER BY alias")]
    key = str(UUID(request_id))
    if operation == "request":
        return request(db, key, mode, **fields)
    if operation == "status":
        return status(db, key)
    if operation == "inspect-transfer":
        if get_request(db, key)["operation"] not in {"export", "import"}:
            raise ValueError("The file request is not a transfer operation.")
        return status(db, key)
    if operation == "stage":
        return stage(db, home, key, expected_sha256=fields.get("expected_sha256"))
    if operation == "prepare-export":
        receipt = stage(db, home, key, operation="export", expected_sha256=fields.get("expected_sha256"))
        return {name: receipt[name] for name in ("sha256", "size")}
    if operation == "prepare-import":
        return prepare_import(db, home, key, **fields)
    if operation == "commit":
        return commit(db, home, key, **fields)
    if operation == "cleanup":
        return cleanup(db, home, key)
    raise ValueError("Unknown file operation.")
