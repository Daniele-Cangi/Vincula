# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Plan/apply destination-owner access for an already installed local Core."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from types import SimpleNamespace
from uuid import UUID, uuid4

# -I excludes the script directory. Only the directory containing this explicit
# entrypoint is added; the working directory and request cannot supply code.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
import node_access


MAX_REQUEST_BYTES = node_access.MAX_PLAN_BYTES + 4096
_PLAN_FIELDS = {"node_id", "profile", "authorized_roots", "file_access", "copy_metadata", "endpoint_binding"}
_SHA256 = re.compile(r"[0-9a-f]{64}")


class InvalidRequest(ValueError):
    """A CLI argument or input document is malformed."""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InvalidRequest(message)


def _absolute(value):
    path = Path(value)
    if (not path.is_absolute() or ".." in path.parts or "~" in path.parts
            or any(ord(character) < 32 or ord(character) == 127 for character in value)):
        raise InvalidRequest("Use an explicit absolute local catalog/state path.")
    return path


def _arguments(argv):
    parser = _Parser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--catalog", required=True, type=_absolute,
                        help="Explicit local Core catalog; never copied from another origin.")
    parser.add_argument("--state-root", type=_absolute, default=jobs.ROOT,
                        help="Existing owner-local Core state; defaults to this account's jobs.ROOT.")
    parser.add_argument("--request", default="-", help="UTF-8 JSON file, or - for stdin (default).")
    return parser.parse_args(argv)


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise InvalidRequest("Duplicate JSON fields are not accepted.")
        result[name] = value
    return result


def _constant(_value):
    raise InvalidRequest("JSON numbers must be finite.")


def _float(value):
    result = float(value)
    if not math.isfinite(result):
        raise InvalidRequest("JSON numbers must be finite.")
    return result


def _request(source, stream):
    if source == "-":
        raw = stream.read(MAX_REQUEST_BYTES + 1)
    else:
        path = Path(source)
        original = path.lstat()
        if (not stat.S_ISREG(original.st_mode) or stat.S_ISLNK(original.st_mode)
                or getattr(original, "st_file_attributes", 0) & 0x400):
            raise InvalidRequest("The request must be a regular local file, without links or reparse points.")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0)
                             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as opened:
            info = os.fstat(opened.fileno())
            if (not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (original.st_dev, original.st_ino)):
                raise InvalidRequest("The request file changed before reading.")
            raw = opened.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        raise InvalidRequest("The owner request exceeds its bounded input limit.")
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique,
                           parse_constant=_constant, parse_float=_float)
    except InvalidRequest:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise InvalidRequest("Supply one UTF-8 JSON object.") from None
    if type(value) is not dict:
        raise InvalidRequest("Supply a JSON object, without a second encoded JSON layer.")
    return value


def runtime_for(root):
    """Bind DB-only adapters to the explicit local state, without initialization."""
    return SimpleNamespace(ROOT=root, DATABASE=root / "jobs.sqlite3", WINDOWS=jobs.WINDOWS,
        files=jobs.files, private_existing=jobs.private_existing, set_mode=jobs.set_mode,
        direct_execution=jobs.direct_execution, transfer_state=jobs.transfer_state,
        large_copy_state=jobs.large_copy_state, copy_endpoint_bindings=jobs.copy_endpoint_bindings,
        copy_io_state=jobs.copy_io_state, resource_policy=jobs.resource_policy)


def _plan_request(request):
    if set(request) != _PLAN_FIELDS:
        raise InvalidRequest("Plan requires exactly node_id, profile, authorized_roots and the three explicit opt-ins.")
    try:
        canonical_id = type(request["node_id"]) is str and str(UUID(request["node_id"])) == request["node_id"]
    except (ValueError, AttributeError):
        canonical_id = False
    if not canonical_id:
        raise InvalidRequest("Use the destination's canonical node UUID.")
    if type(request["profile"]) is not str or request["profile"] not in {"ask", "full"}:
        raise InvalidRequest("Choose ask or full explicitly.")
    if any(type(request[name]) is not bool for name in ("file_access", "copy_metadata", "endpoint_binding")):
        raise InvalidRequest("Each file/copy opt-in must be a JSON boolean, not encoded text.")
    roots = request["authorized_roots"]
    if type(roots) is not list or len(roots) > 32:
        raise InvalidRequest("Use a list of up to 32 explicit authorized roots.")
    for root in roots:
        if (type(root) is not dict or set(root) != {"alias", "path", "writable"}
                or type(root["alias"]) is not str or type(root["path"]) is not str
                or type(root["writable"]) is not bool):
            raise InvalidRequest("Each root needs literal alias/path strings and a writable boolean.")
    return request


def execute(arguments, request):
    runtime = runtime_for(arguments.state_root)
    if arguments.action == "plan":
        values = _plan_request(request)
        return node_access.plan(runtime, operation_id=str(uuid4()), catalog_path=arguments.catalog, **values)
    if (set(request) != {"plan", "expected_plan_sha256"} or type(request.get("plan")) is not dict
            or type(request.get("expected_plan_sha256")) is not str
            or not _SHA256.fullmatch(request["expected_plan_sha256"])):
        raise InvalidRequest("Apply requires the exact plan object and its expected_plan_sha256.")
    body = request["plan"]
    for name, expected in (("catalog", arguments.catalog), ("root", arguments.state_root)):
        value = body.get(name)
        if type(value) is not dict or type(value.get("path")) is not str:
            raise InvalidRequest("The reviewed plan is missing its local catalog/state path.")
        if Path(value["path"]) != expected:
            raise node_access.AccessConflict("The reviewed plan belongs to a different selected local catalog or state root.")
    return node_access.apply(runtime, plan=body, expected_plan_sha256=request["expected_plan_sha256"])


def main(argv=None):
    try:
        arguments = _arguments(argv)
        result = execute(arguments, _request(arguments.request, sys.stdin.buffer))
    except node_access.AccessConflict as error:
        result = {"ok": False, "error": {"code": "conflict", "message": str(error)}}
    except node_access.AccessPrecondition as error:
        result = {"ok": False, "error": {"code": "precondition", "message": str(error)}}
    except FileNotFoundError:
        result = {"ok": False, "error": {"code": "precondition", "message": "Required local Core or request files are unavailable. Check the selected existing paths."}}
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        result = {"ok": False, "error": {"code": "invalid_request", "message": str(error)}}
    except (OSError, sqlite3.DatabaseError):
        result = {"ok": False, "error": {"code": "io_error", "message": "The local configuration or database could not be accessed. Inspect the existing state before another apply."}}
    print(json.dumps(result, ensure_ascii=True, allow_nan=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
