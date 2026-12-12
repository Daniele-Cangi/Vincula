# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed Linux Core copy helper and original-run success receipts.

No MCP, GUI, SSH-agent discovery, approval or elevation. The service's explicit
catalog and installed code are pinned before admission and rechecked before
the original helper performs any operation. A flow result is not a cleanup
receipt: its guardian must exit and supply its separate tree proof first.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import sys

import copy_flow
import copy_io_state as state
import copy_transport
import large_copy_runtime as metadata_runtime
import large_copy_state as metadata
import large_transfer_plans as plans
import node_registry
import transfer_storage as storage

VERSION = 1
MAX_RESULT_BYTES = 1024 * 1024
HELPERS = ("jobs.py", "direct_execution.py", "plan_journal.py", "vincula_capabilities.py",
    "vincula_files.py", "wire_framing.py", "resource_policy.py", "worker_resources.py",
    "execution_plans.py", "transfer_state.py", "transfer_storage.py", "transfer_wire.py",
    "large_transfer_plans.py", "large_files.py", "node_registry.py", "node_ssh.py",
    "large_copy_state.py", "large_copy_runtime.py", "copy_endpoint_bindings.py",
    "copy_endpoint_runtime.py", "copy_io_state.py", "copy_io_exchange.py", "copy_transport.py",
    "copy_flow.py", "copy_controller.py", "copy_io_worker.py", "copy_runtime_api.py")


def _bytes(path, maximum, *, protected=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or protected and (info.st_uid not in {0, os.getuid()} or info.st_mode & 0o022):
            raise ValueError("The Core copy configuration/code is not owner protected.")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError("The Core copy configuration/code exceeds its bound.")
        return raw
    finally:
        os.close(fd)


def _json(raw):
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=copy_transport._unique,
                      parse_float=copy_transport._number, parse_constant=copy_transport._constant)


def helper_digest(runtime):
    folder = Path(runtime.__file__).resolve().parent
    # The installer owns code-directory protection. This digest detects code
    # changes; it is not an attestation of who authorized the loaded Python.
    return state.digest({name: sha256(_bytes(folder / name, 2 * 1024 * 1024, protected=False)).hexdigest() for name in HELPERS})


def load_profile(runtime):
    if sys.platform != "linux" or runtime.WINDOWS is not False:
        raise ValueError("The autonomous copy authority currently requires Linux.")
    raw = _bytes(runtime.ROOT / metadata_runtime.SETTINGS_NAME, metadata_runtime.MAX_SETTINGS_BYTES)
    settings = _json(raw)
    if (not isinstance(settings, dict) or set(settings) != {"version", "node_id", "registry_path"}
            or type(settings["version"]) is not int or settings["version"] != VERSION):
        raise ValueError("Use the explicit Core copy service profile.")
    local_id = plans.identity(settings["node_id"])
    path = settings["registry_path"]
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ValueError("Use a literal absolute service catalog path.")
    catalog_raw = _bytes(Path(path), node_registry.MAX_SERVICE_DOCUMENT_BYTES)
    registry = node_registry.from_service_document(_json(catalog_raw), "linux", "/dev/null")
    if registry.local_id != local_id:
        raise ValueError("The explicit service profile belongs to another authority.")
    ssh = shutil.which("ssh")
    if ssh is None:
        raise ValueError("Install the operator-selected OpenSSH client first.")
    python_path, ssh_path = Path(sys.executable).resolve(strict=True), Path(ssh).resolve(strict=True)
    provider = {"version": 1, "platform": sys.platform, "uid": os.getuid(),
        "python": str(python_path), "python_sha256": sha256(_bytes(python_path, 64 * 1024 * 1024)).hexdigest(),
        "ssh": str(ssh_path), "ssh_sha256": sha256(_bytes(ssh_path, 32 * 1024 * 1024)).hexdigest(),
        "path": os.environ.get("PATH", ""), "agent_socket": os.environ.get("SSH_AUTH_SOCK")}
    return registry, {"profile_sha256": sha256(raw).hexdigest(), "catalog_sha256": sha256(catalog_raw).hexdigest(),
                      "provider_sha256": state.digest(provider), "helpers_sha256": helper_digest(runtime)}


def context(runtime, controller_id, purpose):
    """Read-only preflight, outside SQLite. Never creates bindings or data jobs."""
    if purpose not in {"enrollment", "copy"}:
        raise ValueError("Choose enrollment or copy.")
    registry, pins = load_profile(runtime)
    client = copy_transport.Client(registry, runtime)
    with runtime.transaction() as db:
        row = metadata._row(db, plans.identity(controller_id))
        if row["definition"]["local_node_id"] != registry.local_id:
            raise ValueError("The intent belongs to a different configured authority.")
        if row["definition"]["relay_budget_bytes"] < plans.BLOCK_SIZE:
            raise ValueError("The approved logical copy window must admit one full 4 MiB block.")
    result = dict(pins, version=VERSION, endpoints={})
    for side in state.SIDES:
        proposal = metadata._proposal(row, side)
        node_id = row["definition"]["manifest"]["request"][side]["node_id"]
        registry.get(node_id)
        info, body = client.rpc(node_id, {"action": "copy-binding", "protocol_version": 1, "operation": "info"})
        if (body or not isinstance(info, dict) or type(info.get("framed_binding_rpc_version")) is not int
                or info["framed_binding_rpc_version"] != copy_transport.JSONENTRY_PROTOCOL
                or info.get("enforcement_implemented") is not True or info.get("state_id") != proposal["endpoint_state_id"]):
            raise ValueError("Upgrade and authenticate the receiver's framed binding entry point first.")
        actual, body = client.rpc(node_id, {"action": "copy-binding", "protocol_version": 1,
            "operation": "status", "endpoint_id": proposal["endpoint_id"]})
        if (body or not isinstance(actual, dict) or actual.get("endpoint_id") != proposal["endpoint_id"]
                or actual.get("history_matches") is not True
                or type(actual.get("endpoint_epoch")) is not int or actual["endpoint_epoch"] != proposal["expected_endpoint_epoch"]
                or type(actual.get("binding_revision")) is not int or actual["binding_revision"] < 0):
            raise ValueError("The endpoint history/epoch changed before admission.")
        binding, revision = None, actual["binding_revision"]
        if purpose == "copy":
            if actual.get("phase") != "active" or not isinstance(actual.get("preview"), dict):
                raise ValueError("Copy requires both original active bindings.")
            revision = actual["preview"]["expected_binding_revision"]
            binding = {"revision": actual["binding_revision"], "token": actual["token"],
                       "intent_sha256": actual["intent_sha256"], "preview": actual["preview"]}
        elif actual.get("managed") is True:
            raise ValueError("An existing binding must be explicitly reconciled before enrollment.")
        result["endpoints"][side] = {"node_id": node_id, "endpoint_id": proposal["endpoint_id"],
            "state_id": proposal["endpoint_state_id"], "epoch": proposal["expected_endpoint_epoch"],
            "proposal_sha256": proposal["proposal_sha256"], "expected_binding_revision": revision, "binding": binding}
    # Detect edits during probes rather than pinning a mixture of configurations.
    _, current = load_profile(runtime)
    if current != pins:
        raise ValueError("The Core copy service configuration changed during preflight.")
    return state._context(row, result)


def result_path(runtime, ticket, *, create=False):
    claim = state.launch_ticket(ticket["claim"])
    if state.canonical(claim) != state.canonical(ticket):
        raise ValueError("The immutable original launch ticket differs.")
    folder = runtime.ROOT / "copy-io" / "results" / ticket["claim"]["generation"]
    if create:
        for path in (runtime.ROOT / "copy-io", folder.parent, folder):
            runtime._io_directory(path)
    else:
        runtime.private_existing(folder, directory=True)
    return folder / (ticket["claim"]["run_id"] + "-" + ticket["claim"]["cleanup_nonce"] + ".json")


def _validated_result(row, result):
    definition = row["definition"]
    expected = {"version": 1, "run_id": row["run_id"], "controller_id": row["controller_id"],
        **{key: definition[key] for key in ("controller_epoch", "authority_state_id", "manifest_sha256", "intent_sha256")}}
    if (not isinstance(result, dict) or set(result) != set(expected) | {"phase", "header", "receipt", "progress", "endpoints", "endpoint_proofs"}
            or any(type(result[key]) is not type(value) or result[key] != value for key, value in expected.items())
            or result["phase"] != ("enrollment-bound" if definition["purpose"] == "enrollment" else "copy-completed")
            or not isinstance(result["endpoints"], dict) or set(result["endpoints"]) != set(state.SIDES)
            or not isinstance(result["endpoint_proofs"], dict) or set(result["endpoint_proofs"]) != set(state.SIDES)
            or not isinstance(result["progress"], dict) or set(result["progress"]) != {"blocks_checked", "blocks_copied", "bytes_copied"}):
        raise ValueError("The closed original flow result differs.")
    for number in result["progress"].values():
        state._integer(number)
    context = definition["runtime_context"]["endpoints"]
    header = storage.validate_header(result["header"])
    if header["export_id"] != context["source"]["endpoint_id"]:
        raise ValueError("The flow header belongs to another export.")
    for side in state.SIDES:
        if (not isinstance(result["endpoints"][side], dict) or set(result["endpoints"][side]) != {"status", "binding"}
                or not isinstance(result["endpoints"][side]["status"], dict)
                or result["endpoints"][side]["status"].get("id") != context[side]["endpoint_id"]):
            raise ValueError("The closed flow endpoint observations differ.")
    if definition["purpose"] == "copy":
        receipt = result["receipt"]
        if (not isinstance(receipt, dict) or set(receipt) != set(header) | {"import_id", "published"}
                or receipt["published"] is not True
                or receipt["import_id"] != definition["runtime_context"]["endpoints"]["destination"]["endpoint_id"]
                or any(receipt[key] != value for key, value in header.items())):
            raise ValueError("Copy success requires its original exact publication receipt.")
    elif result["receipt"] is not None or any(result["progress"].values()):
        raise ValueError("Enrollment cannot claim publication or copied blocks.")
    return result


def _authenticated_result(db, row, result):
    """Read-only proof from actual recorded ACKs, never result-file assertions."""
    controller = state._scope(db, row)
    manifest, context = controller["definition"]["manifest"], row["definition"]["runtime_context"]["endpoints"]
    latest_status, latest_binding, cleanup, bind_acks, queued = {}, {}, {}, {}, []
    publication, offset, checked, copied, copied_bytes = None, 0, set(), set(), 0
    first_after_queue, queue_ack_job = None, None
    while True:
        page = state.calls(db, row["run_id"], offset)
        if not page:
            break
        for call in page:
            offset = call["handle"]["sequence"]
            record = call["results"][0]["result"] if len(call["results"]) == 1 else {}
            kind = record.get("kind")
            if call["phase"] != "recorded" or kind not in {"ack", "commit_observed", "block_observed", "cleanup_observed"}:
                raise ValueError("Only fully acknowledged original calls can complete a flow.")
            descriptor, actual = call["descriptor"], record["result"]
            side = next((side for side in state.SIDES if context[side]["node_id"] == descriptor["peer_node_id"]), None)
            if side is None or descriptor["peer_state_id"] != context[side]["state_id"]:
                raise ValueError("An original ACK belongs to another endpoint history.")
            request = descriptor["request"]
            action, operation = request["action"], request["operation"]
            if kind == "commit_observed" and (action, operation) != ("large-files", "queue"):
                raise ValueError("A commit observation cannot replace another call acknowledgment.")
            if kind == "block_observed" and (action, operation) != ("large-files", "block-write"):
                raise ValueError("A block observation cannot replace another call acknowledgment.")
            if kind == "cleanup_observed":
                prior = latest_status.get(side, (None, {}))[1]
                if ((action, operation) != ("large-files", "cleanup")
                        or not state.cleanup_matches(descriptor, actual, prior=prior)):
                    raise ValueError("A cleanup observation must prove the original endpoint transition.")
            if action == "copy-binding" and operation == "status":
                latest_binding[side] = (offset, actual)
            elif action == "copy-binding" and operation == "bind":
                bind_acks[side] = (offset, actual)
            elif action == "large-files" and operation == "status":
                latest_status[side] = (offset, actual)
                if side == "destination" and isinstance(actual, dict) and actual.get("receipt") is not None:
                    publication = publication or (offset, actual["receipt"])
                if side == "destination" and queued and first_after_queue is None:
                    first_after_queue = actual.get("job") if isinstance(actual, dict) else None
            elif action == "large-files" and operation == "cleanup":
                if publication is None:
                    raise ValueError("Cleanup cannot precede an authenticated publication receipt.")
                cleanup[side] = (offset, actual)
            elif action == "large-files" and operation == "queue":
                if side != "destination":
                    raise ValueError("This flow cannot enqueue source preparation.")
                queue_ack_job = (state.observed_commit_job(row["run_id"], descriptor, actual) if kind == "commit_observed"
                                 else actual.get("job_id") if isinstance(actual, dict) else None)
                if queue_ack_job is not None:
                    plans.identity(queue_ack_job)
                queued.append(offset)
            elif action == "large-files" and operation in {"verify-block", "block-write"}:
                reference = descriptor["body"]["block"]
                index = reference["index"]
                if side != "destination":
                    raise ValueError("The acknowledged block direction differs.")
                if operation == "verify-block":
                    if not isinstance(actual, dict) or set(actual) != {"valid"} or type(actual["valid"]) is not bool or index in checked:
                        raise ValueError("The original block checks differ from the flow progress.")
                    checked.add(index)
                else:
                    if kind == "block_observed":
                        if not state.observed_block_present(descriptor, actual):
                            continue
                    elif actual != {"block": reference}:
                        raise ValueError("The original block write ACK differs.")
                    if index in copied:
                        raise ValueError("The original block write ACK differs.")
                    copied.add(index);copied_bytes += reference["size"]
    expected_progress = {"blocks_checked": len(checked), "blocks_copied": len(copied), "bytes_copied": copied_bytes}
    if result["progress"] != expected_progress or not copied <= checked:
        raise ValueError("Flow progress differs from its actual original ACK ledger.")
    learned = db.execute("SELECT header,header_sha256 FROM copy_io_content WHERE run_id=?", (row["run_id"],)).fetchone()
    if not learned or learned[0] != state.canonical(result["header"]) or learned[1] != state.digest(result["header"]):
        raise ValueError("The flow header was not learned from its authenticated source status.")
    if len(queued) > 1:
        raise ValueError("A successful original flow cannot replay commit queue.")
    for side in state.SIDES:
        endpoint, actual = context[side], result["endpoints"][side]
        if side not in latest_status or state.canonical(actual["status"]) != state.canonical(latest_status[side][1]):
            raise ValueError("The result must contain the last actual endpoint status ACK.")
        status = actual["status"]
        role = "export" if side == "source" else "import"
        expected_spec = plans.endpoint_spec(manifest, role, status.get("spec", {}).get("source_sha256") if side == "destination" else None)
        if status.get("version") != 2 or status.get("id") != endpoint["endpoint_id"] or status.get("spec") != expected_spec:
            raise ValueError("The acknowledged endpoint request differs from its immutable manifest.")
        if (result["header"]["size"] > manifest["request"]["max_bytes"]
                or status.get("header") != result["header"] and (side == "source" or row["definition"]["purpose"] == "copy" or status.get("header") is not None)):
            raise ValueError("The actual endpoint content differs from the source commitment.")
        if side not in latest_binding:
            raise ValueError("A success result requires its actual final binding status ACK.")
        binding_status = latest_binding[side][1]
        preview = binding_status.get("preview")
        proposal = metadata._proposal(controller, side)
        expected_preview = {"version": 1, "manifest": manifest, "proposal": proposal, "local_node_id": endpoint["node_id"],
            "request_sha256": status["request_sha256"], "expected_binding_revision": endpoint["expected_binding_revision"]}
        if binding_status.get("history_matches") is not True or preview != expected_preview or binding_status.get("intent_sha256") != state.digest(expected_preview):
            raise ValueError("The recorded final binding preview differs from its original scope.")
        binding = {"version": 1, "phase": binding_status["phase"], "endpoint_id": endpoint["endpoint_id"], "state_id": endpoint["state_id"],
            "endpoint_epoch": binding_status["endpoint_epoch"], "revision": binding_status["binding_revision"], "token": binding_status["token"],
            "intent_sha256": binding_status["intent_sha256"], "preview": preview}
        if state.canonical(actual["binding"]) != state.canonical(binding) or state.canonical(state._current_binding(db, row, side)) != state.canonical(binding):
            raise ValueError("The result binding differs from its actual authenticated observation.")
        expected_proof = {key: endpoint[key] for key in ("node_id", "endpoint_id", "state_id", "proposal_sha256")}
        expected_proof.update(epoch=binding["endpoint_epoch"], token=binding["token"], revision=binding["revision"],
            proof="endpoint-quiescent" if row["definition"]["purpose"] == "copy" else "binding-confirmed")
        if result["endpoint_proofs"][side] != expected_proof:
            raise ValueError("The result proof differs from its actual original observations.")
        job = status.get("job")
        if job is not None and (job.get("kind") != ("prepare" if side == "source" else "commit")
                or job.get("cleanup_confirmed") is not True or job.get("state") != "completed"
                or type(job.get("exit_code")) is not int or job["exit_code"] != 0):
            raise ValueError("The original file job cleanup/outcome is unconfirmed.")
        if row["definition"]["purpose"] == "copy":
            if (side not in cleanup or cleanup[side][0] >= latest_status[side][0] or publication is None
                    or cleanup[side][0] <= publication[0] or cleanup[side][1].get("state") != "cleaned"
                    or type(cleanup[side][1].get("reserved_bytes")) is not int or cleanup[side][1]["reserved_bytes"] != 0
                    or any(cleanup[side][1].get(key) != status.get(key) for key in ("id", "version", "spec", "epoch", "header", "receipt"))
                    or status.get("state") != "cleaned"
                    or type(status.get("reserved_bytes")) is not int or status["reserved_bytes"] != 0):
                raise ValueError("Actual cleanup and subsequent final status ACKs are required.")
            if side == "destination" and (job is None or status.get("receipt") != result["receipt"] or publication[1] != result["receipt"]):
                raise ValueError("The original commit/publication ACK differs from the flow receipt.")
        else:
            saved = db.execute("SELECT phase,receipt FROM large_copy_outbox WHERE controller_id=? AND epoch=? AND side=?",
                (row["controller_id"], row["definition"]["controller_epoch"], side)).fetchone()
            expected_ack = {"version": 1, "side": side, "endpoint_id": proposal["endpoint_id"], "endpoint_state_id": proposal["endpoint_state_id"],
                "endpoint_epoch": proposal["expected_endpoint_epoch"], "binding": proposal["binding"], "proposal_sha256": proposal["proposal_sha256"], "bound": True}
            if (side not in bind_acks or binding["phase"] != "active" or latest_binding[side][0] <= bind_acks[side][0]
                    or bind_acks[side][1] != expected_ack or not saved or saved[0] != "confirmed" or json.loads(saved[1]) != expected_ack):
                raise ValueError("Enrollment completion needs both actual binding ACKs and final active observations.")
    if (result["endpoints"]["destination"]["status"]["spec"]["source_sha256"] != result["header"]["request_sha256"]
            or result["endpoints"]["source"]["status"]["request_sha256"] != result["header"]["request_sha256"]):
        raise ValueError("The exact endpoint request/content commitments disagree.")
    if queued:
        destination_job = result["endpoints"]["destination"]["status"]["job"]["id"]
        if (not isinstance(first_after_queue, dict) or first_after_queue.get("id") != destination_job
                or queue_ack_job not in {None, destination_job}):
            raise ValueError("The original commit job identity changed after queue.")
    return result


def load_result(runtime, ticket):
    try:
        path = result_path(runtime, ticket)
        runtime.private_existing(path)
        raw = _bytes(path, MAX_RESULT_BYTES)
    except FileNotFoundError:
        return None
    packet = _json(raw)
    if (not isinstance(packet, dict) or set(packet) != {"version", "ticket", "result"}
            or type(packet["version"]) is not int or packet["version"] != 1
            or state.canonical(packet["ticket"]) != state.canonical(ticket)):
        raise ValueError("Use the original private copy result packet.")
    with runtime.transaction() as db:
        row, _ = state._ticket(db, ticket, held=False)
        return _authenticated_result(db, row, _validated_result(row, packet["result"]))


def reconcile_completed(runtime, ticket, *, crash_receipt=None):
    """Reconcile closed flow evidence after original guardian custody has ended."""
    if crash_receipt is not None:
        expected = dict(ticket["claim"], kind="copy-io-cleanup", protocol_version=1,
                        intent_sha256=ticket["intent_sha256"], proof="guardian-tree-quiescent")
        if state.canonical(crash_receipt) != state.canonical(expected):
            raise ValueError("Crash recovery requires the exact original guardian cleanup.")
    result = load_result(runtime, ticket)
    if result is None:
        return False
    with runtime.transaction() as db:
        row, _ = state._ticket(db, ticket, held=False)
        if crash_receipt is not None:
            if row["finished"] is not None:
                return False
            state.finish_local(db, crash_receipt, "completed")
        elif row["finished"] is None or row["outcome"] != "completed":
            return False
        _authenticated_result(db, row, result)
        evidence = {"version": 1, "kind": "copy-io-reconciliation", "claim": ticket["claim"],
            "intent_sha256": ticket["intent_sha256"], "calls_sha256": state.calls_sha256(db, row["run_id"]),
            "endpoints": result["endpoint_proofs"], "relay": None}
        if row["definition"]["purpose"] == "copy":
            evidence["relay"] = {"run_id": row["run_id"], "context_sha256": ticket["claim"]["context_sha256"], "proof": "relay-quiescent"}
        state.reconcile_run(db, row["run_id"], evidence)
        if row["definition"]["purpose"] == "copy":
            # The original copy, its actual endpoint cleanup ACKs and local
            # guardian are now reconciled. Retire only that metadata intent,
            # atomically, so completed copies do not exhaust enrollment slots.
            original = row["definition"]
            current = metadata._row(db, row["controller_id"])
            if (current["runtime_run_id"] is not None or current["worker_generation"] != ticket["claim"]["generation"]
                    or current["intent_sha256"] != original["intent_sha256"]
                    or current["definition"]["authority_state_id"] != original["authority_state_id"]):
                raise ValueError("A successor or another runtime cannot be retired by an old copy.")
            if current["phase"] == "enrolling" and current["epoch"] == original["controller_epoch"]:
                metadata.control(db, row["controller_id"], "stop", expected_controller_epoch=current["epoch"],
                    expected_authority_state_id=original["authority_state_id"])
                current = metadata._row(db, row["controller_id"])
            if (current["phase"] not in {"stopping", "stopped"} or current["stopped_from_epoch"] != original["controller_epoch"]
                    or current["epoch"] != original["controller_epoch"] + 1):
                raise ValueError("Retire only the exact cleanup-confirmed original metadata epoch.")
            if current["phase"] != "stopped" or current["cleanup_epoch"] != current["epoch"]:
                metadata.confirm_cleanup(db, row["controller_id"], {
                    "controller_id": row["controller_id"], "controller_epoch": current["epoch"],
                    "previous_controller_epoch": current["stopped_from_epoch"], "worker_generation": current["worker_generation"],
                    "runtime_run_id": None}, expected_controller_epoch=current["epoch"],
                    expected_authority_state_id=original["authority_state_id"])
    return True


def _runtime(root):
    # Both normal jobs.py and isolated runpy workers retain the original owner.
    for name in ("__main__", "jobs"):
        module = sys.modules.get(name)
        runtime = getattr(module, "LOCAL_RUNTIME", None)
        if runtime is not None and runtime.ROOT == Path(root):
            return runtime
    raise ValueError("The fixed copy helper requires its original jobs runtime.")


def run_local(root, run_id, state_id, context_sha256):
    runtime = _runtime(root)
    run_id, state_id = plans.identity(run_id), plans.identity(state_id)
    with runtime.transaction() as db:
        row = state.details(db, run_id)
        record = db.execute("SELECT document FROM copy_io_claims WHERE run_id=? AND released IS NULL", (run_id,)).fetchone()
        if not record:
            raise ValueError("The original held I/O claim is missing.")
        ticket = state.launch_ticket(json.loads(record[0]))
        if ticket["claim"]["authority_state_id"] != state_id or ticket["claim"]["context_sha256"] != context_sha256:
            raise ValueError("The private helper launch scope differs.")
        state.guard_launch(db, ticket)
    registry, pins = load_profile(runtime)
    context_value = row["definition"]["runtime_context"]
    if pins != {key: context_value[key] for key in pins}:
        raise ValueError("The original configuration/provider/helpers changed before execution.")
    path = result_path(runtime, ticket, create=True)
    if path.exists():
        raise ValueError("An original helper may not replay a completed flow.")
    result = copy_flow.execute(runtime, ticket, copy_transport.Client(registry, runtime))
    _validated_result(row, result)
    packet = {"version": 1, "ticket": ticket, "result": result}
    if len(state.canonical(packet).encode("utf-8")) > MAX_RESULT_BYTES:
        raise ValueError("The copy result exceeds its acceptance bound.")
    runtime.publish_private_packet(path, packet, maximum=MAX_RESULT_BYTES)
    return 0
