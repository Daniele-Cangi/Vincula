# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Owner-local node setup: reviewed registration, then read-only observation.

Plans contain origin-local paths and are not public invitations. Requested
destination permissions are intent only: neither registration nor probing
installs a runtime, changes policy, starts jobs, or enables a desktop session.
"""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
from uuid import UUID

import node_enrollment as enrollment
import node_probe
import nodes


FORMAT = "vincula-node-setup"
VERSION = 1
_DIGEST = re.compile(r"[0-9a-f]{64}")
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_WINDOWS_RESERVED = re.compile(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", re.IGNORECASE)
_FIELDS = {"format", "version", "operation_id", "registry_path", "origin_id", "node_id",
           "expected_revision", "invitation", "expected_fingerprint", "endpoint_index",
           "local_connection", "requested_owner_configuration"}


def _require(value, message):
    if not value:
        raise ValueError(message)


def _uuid(value):
    try:
        valid = type(value) is str and str(UUID(value)) == value
    except (ValueError, AttributeError):
        valid = False
    _require(valid, "Specify a canonical operation or node UUID.")
    return value


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _destination_path(text, family):
    _require(type(text) is str and 0 < len(text) <= 32768
             and not any(ord(char) < 32 or ord(char) == 127 for char in text),
             "Specify a literal destination root path.")
    path = PureWindowsPath(text) if family == "windows" else PurePosixPath(text)
    _require(path.is_absolute() and ".." not in path.parts and "~" not in path.parts
             and (family == "windows" or "\\" not in text),
             "Requested roots must be absolute paths for the destination OS.")
    if family == "windows":
        _require(all(not part.endswith((" ", "."))
                     and not any(char in part for char in '<>:"|?*')
                     and not _WINDOWS_RESERVED.fullmatch(part.split(".", 1)[0])
                     for part in path.parts[1:]), "Specify a literal Windows directory path.")
    return str(path)


def _configuration(profile, roots, family):
    _require(type(profile) is str and profile in {"ask", "full"}, "Choose the requested Ask or Full profile.")
    _require(type(roots) is list and len(roots) <= 32, "Specify at most 32 requested destination roots.")
    result, aliases = [], set()
    for root in roots:
        _require(type(root) is dict and set(root) == {"alias", "path", "writable"},
                 "Each requested root needs alias, destination path and writable.")
        alias, text = root["alias"], root["path"]
        _require(type(alias) is str and _ALIAS.fullmatch(alias) and alias not in aliases,
                 "Requested root aliases must be distinct literal names.")
        path = _destination_path(text, family)
        _require(type(root["writable"]) is bool, "Requested writable must be a boolean.")
        aliases.add(alias)
        result.append({"alias": alias, "path": path, "writable": root["writable"]})
    return {"profile": profile, "authorized_roots": result}


def _entry(path, invitation, endpoint_index, local_connection):
    pin = path.parent / "enrollment-known-hosts" / (invitation["node"]["id"] + ".known_hosts")
    entry = {**invitation["node"], "aliases": [],
             "ssh": {**invitation["endpoints"][endpoint_index], **local_connection,
                     "known_hosts_file": str(pin)}}
    content = (f"vincula-{invitation['node']['id']} ssh-ed25519 "
               f"{invitation['ssh_host_key']['key']}\n").encode("ascii")
    return entry, pin, content


def _inputs(path, *, operation_id, expected_revision, invitation, expected_fingerprint,
            endpoint_index, local_connection, requested_profile, authorized_roots):
    _uuid(operation_id)
    invitation = enrollment.validate_invitation(invitation)
    _require(type(expected_revision) is str and _DIGEST.fullmatch(expected_revision),
             "Specify the current origin registry revision.")
    enrollment._check_import_parameters(invitation, expected_revision, expected_fingerprint, endpoint_index)
    connection = enrollment._connection(local_connection)
    configuration = _configuration(requested_profile, authorized_roots, invitation["node"]["family"])
    return {"format": FORMAT, "version": VERSION, "operation_id": operation_id,
            "registry_path": str(path), "node_id": invitation["node"]["id"],
            "expected_revision": expected_revision, "invitation": invitation,
            "expected_fingerprint": expected_fingerprint, "endpoint_index": endpoint_index,
            "local_connection": connection, "requested_owner_configuration": configuration}


def _stages(registered=False, checks=None):
    checks = {} if checks is None else checks
    return {"registry": {"state": "registered" if registered else "planned"},
            "ssh": deepcopy(checks.get("ssh", {"state": "unchecked"})),
            "identity": deepcopy(checks.get("identity", {"state": "unchecked"})),
            "runtime": deepcopy(checks.get("helper", {"state": "unchecked"})),
            "worker": {"state": "unverified"},
            "permissions": {"state": "requires_destination_owner", "applied": False},
            "desktop": {"state": "unchecked", "optional": True}}


def _remaining():
    return ["Authorize this origin's public SSH identity on the destination if needed.",
            "The destination owner must prepare its runtime and apply the requested profile and roots locally.",
            "Verify the live worker with an authorized job and its original result.",
            "Configure optional desktop deployment and local graphical consent separately."]


def plan(path, *, operation_id, expected_revision, invitation, expected_fingerprint,
         endpoint_index, local_connection, requested_profile, authorized_roots):
    """Validate a reviewable origin-specific plan without writes or network I/O."""
    path = Path(path).resolve()
    body = _inputs(path, operation_id=operation_id, expected_revision=expected_revision,
                   invitation=invitation, expected_fingerprint=expected_fingerprint,
                   endpoint_index=endpoint_index, local_connection=local_connection,
                   requested_profile=requested_profile, authorized_roots=authorized_roots)
    before = nodes.snapshot(path)
    _require(before["registry"] is not None, "Register this origin before preparing another node.")
    if before["revision"] != expected_revision:
        raise enrollment.EnrollmentConflict("The origin registry changed. Prepare a fresh setup plan.")
    body["origin_id"] = before["registry"]["local"]
    _require(body["node_id"] != body["origin_id"], "A setup invitation cannot replace this origin.")
    entry, pin, content = _entry(path, body["invitation"], endpoint_index, body["local_connection"])
    existing = next((node for node in before["registry"]["nodes"] if node["id"] == body["node_id"]), None)
    if existing is not None and existing != entry:
        raise enrollment.EnrollmentConflict("This node already has a different origin-local route or identity.")
    enrollment._check_pin_directory(pin.parent, missing_ok=True)
    previous_pin = enrollment._pin_bytes(pin)
    if (previous_pin is not None or existing is not None) and previous_pin != content:
        raise enrollment.EnrollmentConflict("The existing host-key pin requires explicit inspection.")
    candidate = deepcopy(before["registry"])
    if existing is None:
        candidate["nodes"].append(entry)
    nodes.validate(candidate)
    raw = _canonical(body)
    _require(len(raw) <= 131072, "The node setup plan exceeds its bound.")
    return {**before, "state": "planned", "ready": False, "operation_id": operation_id,
            "node_id": body["node_id"], "plan": body, "plan_sha256": sha256(raw).hexdigest(),
            "stages": _stages(), "remaining_steps": _remaining()}


def _reviewed(path, value, expected_sha256):
    _require(type(value) is dict and set(value) == _FIELDS, "Exact node setup plan fields required.")
    _require(type(expected_sha256) is str and _DIGEST.fullmatch(expected_sha256), "An explicit setup plan SHA256 is required.")
    raw = _canonical(value)
    _require(len(raw) <= 131072 and sha256(raw).hexdigest() == expected_sha256, "The reviewed setup plan changed.")
    value = json.loads(raw)
    _require(value["format"] == FORMAT and type(value["version"]) is int and value["version"] == VERSION,
             "Unsupported node setup plan version.")
    configuration = value["requested_owner_configuration"]
    _require(type(configuration) is dict and set(configuration) == {"profile", "authorized_roots"},
             "Exact requested destination configuration required.")
    normalized = _inputs(path, operation_id=value["operation_id"], expected_revision=value["expected_revision"],
                         invitation=value["invitation"], expected_fingerprint=value["expected_fingerprint"],
                         endpoint_index=value["endpoint_index"], local_connection=value["local_connection"],
                         requested_profile=configuration["profile"], authorized_roots=configuration["authorized_roots"])
    normalized["origin_id"] = _uuid(value["origin_id"])
    _require(normalized == value and normalized["node_id"] != normalized["origin_id"],
             "The setup plan belongs to another origin, path or noncanonical request.")
    return value


def apply(path, *, plan, expected_plan_sha256):
    """Import once, then observe; failed observation never undoes registration.

    Replaying a reviewed plan delegates to enrollment's exact route+pin retry
    rule. It cannot rotate trust, rewrite a route, apply policy, or start a job.
    """
    path = Path(path).resolve()
    body = _reviewed(path, plan, expected_plan_sha256)
    before = nodes.snapshot(path)
    if before["registry"] is None or before["registry"]["local"] != body["origin_id"]:
        raise enrollment.EnrollmentConflict("The setup origin changed. Prepare a fresh plan.")
    imported = enrollment.import_invitation(path, body["invitation"],
        expected_revision=body["expected_revision"], expected_fingerprint=body["expected_fingerprint"],
        endpoint_index=body["endpoint_index"], local_connection=body["local_connection"])
    result = {name: imported[name] for name in ("ok", "revision", "registry", "node_id")}
    result.update(state="partial", ready=False, operation_id=body["operation_id"],
                  plan_sha256=expected_plan_sha256, registration_retained=True, stages=_stages(True),
                  requested_owner_configuration=deepcopy(body["requested_owner_configuration"]),
                  owner_configuration_applied=False, remaining_steps=_remaining())
    try:
        checked = node_probe.check_node(path, node_id=body["node_id"], expected_revision=imported["revision"])
        report = checked["node_check"]
        _require(report["origin_id"] == body["origin_id"] and report["node_id"] == body["node_id"]
                 and report["revision"] == imported["revision"], "Node observation differs from this setup.")
        checks = report["checks"]
        result["stages"] = _stages(True, checks)
        result["node_check"] = report
        if (checks["ssh"]["state"] == "authenticated" and checks["identity"]["state"] == "match"
                and checks["helper"]["state"] == "compatible_on_disk" and checks["policy"]["state"] == "observed"):
            result["state"] = "checked"
    except enrollment.EnrollmentConflict:
        result["probe_error"] = {"code": "conflict", "message": "Node configuration changed during verification; registration is retained."}
    except (OSError, ValueError, TypeError, KeyError, StopIteration, subprocess.SubprocessError):
        result["probe_error"] = {"code": "probe_failed", "message": "Node verification did not complete; registration is retained."}
    return result
