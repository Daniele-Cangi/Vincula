# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""One original Core copy run. No process launch, slot release or MCP import.

Every endpoint call has a committed complete intent before transport. Unknown
effects stop local data admission and preserve the original exception/custody.
Only the external original guardian may prove local cleanup or release a slot.
After a worker crash a verified checkpoint may continue with new call handles.
"""
from hashlib import sha256
import json
import time

import copy_io_state as state
import large_copy_state as metadata
import large_transfer_plans as plans
import transfer_state as files
import transfer_storage as storage

SIDES = ("source", "destination")
POLL_SECONDS = 0.1


class Flow:
    def __init__(self, runtime, ticket, client, pause):
        self.runtime, self.ticket, self.client, self.pause = runtime, ticket, client, pause
        with runtime.transaction() as db:
            row = state.guard_launch(db, ticket)
            self.checkpoint = state.resumed_copy(db, row)
            self.bindings = {side: state._current_binding(db, row, side) for side in self.checkpoint.cleaned}
            controller = metadata._row(db, row["controller_id"])
            if controller["definition"]["relay_budget_bytes"] < plans.BLOCK_SIZE:
                raise ValueError("The approved logical copy window must admit one full 4 MiB block.")
            self.manifest = plans.validate_manifest(controller["definition"]["manifest"])
        self.row, self.definition = row, row["definition"]
        self.context = self.definition["runtime_context"]
        self.proposals = {side: metadata._proposal(controller, side) for side in SIDES}
        self.sequence = self.checkpoint.sequence
        self.statuses = {}
        self.header, self.receipt = None, None
        self.cleaned = set()
        self.progress = {"blocks_checked": len(self.checkpoint.checked), "blocks_copied": len(self.checkpoint.written),
                         "bytes_copied": sum(block["size"] for block in self.checkpoint.written.values())}

    def fence(self, error):
        # No new network I/O while an original Attempt might still be alive.
        # Retain it unchanged for the guardian and later explicit reconciliation.
        try:
            with self.runtime.transaction() as db:
                state.request_run_stop(db, self.row["run_id"],
                    expected_controller_epoch=self.definition["controller_epoch"],
                    expected_authority_state_id=self.definition["authority_state_id"])
        except BaseException as failure:
            error.copy_flow_fence_error = type(failure).__name__
        error.copy_flow_evidence = {"run_id": self.row["run_id"], "endpoints": self.statuses,
                                    "bindings": self.bindings, "header": self.header,
                                    "receipt": self.receipt, "progress": dict(self.progress)}

    def wait(self):
        with self.runtime.transaction() as db:
            state.guard_poll(db, self.ticket)
        remaining = self.manifest["plan"]["expires_at"] - time.time()
        if remaining <= 0:
            raise ValueError("The original immutable transfer expired.")
        self.pause(min(POLL_SECONDS, remaining))  # Always outside SQLite.

    def call(self, side, action, operation, *, cls="observe", payload=b"", body=None, queue=None, validate=None, **fields):
        endpoint = self.context["endpoints"][side]
        request = {"action": action, "protocol_version": 2 if action == "large-files" else 1, "operation": operation}
        if action == "large-files":
            request.update(request_id=endpoint["endpoint_id"], expected_state_id=endpoint["state_id"])
        elif operation != "prepare":
            request["endpoint_id"] = endpoint["endpoint_id"]
        request.update(fields)
        sequence = self.sequence + 1
        descriptor = {"version": 1, "run_id": self.row["run_id"], "sequence": sequence, "class": cls,
            "authority_node_id": self.manifest["origin"], "authority_state_id": self.definition["authority_state_id"],
            "controller_id": self.row["controller_id"], "controller_epoch": self.definition["controller_epoch"],
            "manifest_sha256": self.definition["manifest_sha256"], "intent_sha256": self.definition["intent_sha256"],
            "peer_node_id": endpoint["node_id"], "peer_state_id": endpoint["state_id"], "request": request,
            "request_sha256": state.digest(request), "body": body, "queue": queue}
        with self.runtime.transaction() as db:
            if action == "copy-binding" and operation in {"prepare", "bind"}:
                metadata.binding_request(db, self.row["controller_id"], side,
                    expected_controller_epoch=self.definition["controller_epoch"],
                    expected_authority_state_id=self.definition["authority_state_id"])
            handle = state.begin_call(db, self.ticket, sequence, descriptor)
        self.sequence = sequence  # The complete WAL above has committed.
        dispatched = False
        try:
            with self.runtime.transaction() as db:
                state.guard_call(db, self.ticket, handle)
            dispatched = True
            result, data = self.client.rpc(endpoint["node_id"], request, payload)
            if not isinstance(result, dict) or type(data) is not bytes or operation != "block-read" and data:
                raise ValueError("Unexpected bounded endpoint response.")
            if validate is not None:
                validate(result, data)
            with self.runtime.transaction() as db:
                # This append remains valid when Stop won during transport.
                state.record_call_result(db, handle, result_kind="ack", result=result)
            return result, data
        except BaseException as error:
            try:
                with self.runtime.transaction() as db:
                    state.record_call_result(db, handle, result_kind="unknown", result={
                        "error_type": type(error).__name__, "stage": "transport_or_reply" if dispatched else "pre_transport_guard"})
            except BaseException as failure:
                error.copy_flow_record_error = type(failure).__name__
            raise

    def endpoint(self, side, value):
        role = "export" if side == "source" else "import"
        endpoint = self.context["endpoints"][side]
        if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 2 or value.get("id") != endpoint["endpoint_id"]:
            raise ValueError("The authenticated endpoint identity differs.")
        expected = files.validate_spec(plans.endpoint_spec(self.manifest, role,
            value.get("spec", {}).get("source_sha256") if role == "import" else None))
        if value.get("spec") != expected:
            raise ValueError("The endpoint request differs from the original manifest.")
        files._digest(value.get("request_sha256"))
        if type(value.get("epoch")) is not int or value["epoch"] < endpoint["epoch"]:
            raise ValueError("The endpoint epoch moved outside its original scope.")
        header = value.get("header")
        if header is not None:
            storage.validate_header(header)
            source_digest = value["request_sha256"] if role == "export" else expected["source_sha256"]
            if header["export_id"] != self.manifest["plan"]["source_id"] or header["request_sha256"] != source_digest or header["size"] > self.manifest["request"]["max_bytes"]:
                raise ValueError("The immutable export header differs.")
        receipt = value.get("receipt")
        if receipt is not None:
            if (side != "destination" or header is None or not isinstance(receipt, dict)
                    or set(receipt) != set(header) | {"import_id", "published"}
                    or receipt["published"] is not True or receipt["import_id"] != endpoint["endpoint_id"]
                    or {key: receipt[key] for key in header} != header):
                raise ValueError("The publication receipt differs from the exact header.")
        elif value.get("state") == "published":
            raise ValueError("Publication requires its actual immutable receipt.")
        return value

    def status(self, side):
        value, _ = self.call(side, "large-files", "status", validate=lambda value, data:self.endpoint(side, value))
        if "job" not in value:
            raise ValueError("Use a receiver with original file-job observations.")
        job = value["job"]
        if job is not None:
            plans.identity(job.get("id"))
            if job.get("kind") != ("prepare" if side == "source" else "commit") or type(job.get("cleanup_confirmed")) is not bool:
                raise ValueError("The original endpoint job observation differs.")
        self.statuses[side] = value
        if side == "source" and value["header"] is not None:
            if self.header is not None and self.header != value["header"]:
                raise ValueError("The prepared source content changed.")
            self.header = value["header"]
        if side == "destination" and value["receipt"] is not None:
            if self.header is None or value["header"] != self.header:
                raise ValueError("The destination publication differs from the original export.")
            self.receipt = value["receipt"]
        return value

    def binding(self, side, *, intent=None, control=False):
        fields = {"intent_sha256": intent} if intent is not None else {}
        value, _ = self.call(side, "copy-binding", "status", **fields)
        endpoint = self.context["endpoints"][side]
        if (value.get("version") != 1 or value.get("endpoint_id") != endpoint["endpoint_id"]
                or value.get("history_matches") is not True):
            raise ValueError("The authenticated binding history differs.")
        if value.get("preview") is None:
            if (value.get("phase") != "unmanaged" or value.get("managed") is not False or value.get("token") is not None
                    or value.get("binding_revision") != endpoint["expected_binding_revision"]):
                raise ValueError("Another binding owns this endpoint.")
            return value
        preview = value["preview"]
        expected_preview = {"version": 1, "manifest": self.manifest, "proposal": self.proposals[side],
            "local_node_id": endpoint["node_id"], "request_sha256": self.statuses[side]["request_sha256"],
            "expected_binding_revision": endpoint["expected_binding_revision"]}
        if preview != expected_preview or value.get("intent_sha256") != state.digest(expected_preview):
            raise ValueError("The full original binding preview differs.")
        phase = "prepared" if value.get("phase") == "unmanaged" else value.get("phase")
        observation = {"version": 1, "phase": phase, "endpoint_id": endpoint["endpoint_id"], "state_id": endpoint["state_id"],
            "endpoint_epoch": value["endpoint_epoch"], "revision": value["binding_revision"], "token": value["token"],
            "intent_sha256": value["intent_sha256"], "preview": preview}
        with self.runtime.transaction() as db:
            state.observe_binding(db, self.ticket, side, observation, control=control)
        self.bindings[side] = observation
        return value

    def original_job_done(self, side, value, *, required=False, job_id=None):
        job = value["job"]
        if job is None:
            if required:
                raise ValueError("No original supervised file job is recorded.")
            return True
        if job_id is not None and job["id"] != job_id:
            raise ValueError("A different file job replaced the original operation.")
        if job.get("state") in {"pending", "queued", "running", "stopping"} or not job["cleanup_confirmed"]:
            return False
        if job.get("state") != "completed" or type(job.get("exit_code")) is not int or job["exit_code"] != 0:
            raise ValueError("The original file job requires explicit reconciliation.")
        return True

    def source_ready(self):
        original = None
        while True:
            value = self.status("source")
            job = value["job"]
            if original is None and job is not None:
                original = job["id"]
            done = self.original_job_done("source", value, job_id=original)
            if done and value["header"] is not None:
                return value
            if done:
                raise ValueError("The completed source preparation has no immutable header.")
            if job is None:
                raise ValueError("Queue source preparation through the existing transfer start first.")
            self.wait()

    def enroll(self):
        self.source_ready()
        destination = self.status("destination")
        if destination["spec"]["source_sha256"] != self.statuses["source"]["request_sha256"]:
            raise ValueError("The endpoint source request bindings disagree.")
        if not self.original_job_done("destination", destination) or destination["receipt"] is not None:
            raise ValueError("Enroll only an idle unpublished destination.")
        for side in SIDES:
            initial = self.binding(side)
            if initial.get("preview") is not None:
                raise ValueError("A new enrollment cannot replay a previously prepared binding.")
            prepared, _ = self.call(side, "copy-binding", "prepare", cls="enrollment", manifest=self.manifest,
                proposal=self.proposals[side], expected_binding_revision=self.context["endpoints"][side]["expected_binding_revision"])
            intent = prepared.get("intent_sha256")
            files._digest(intent)
            while True:
                value = self.binding(side, intent=intent)
                if not value.get("approval_required"):
                    break
                self.wait()
            ack, _ = self.call(side, "copy-binding", "bind", cls="enrollment", expected_state_id=self.context["endpoints"][side]["state_id"],
                expected_intent_sha256=intent, expected_binding_revision=self.context["endpoints"][side]["expected_binding_revision"])
            # Learn a real late r-to-r+1 transition even if Stop won after the
            # ACK. That is control evidence, never permission for new data.
            self.binding(side, intent=intent)
            with self.runtime.transaction() as db:
                metadata.confirm_binding(db, self.row["controller_id"], side, ack, worker_generation=self.ticket["claim"]["generation"],
                    expected_controller_epoch=self.definition["controller_epoch"], expected_authority_state_id=self.definition["authority_state_id"])
        return self.result("enrollment-bound")

    def data(self, side, operation, **fields):
        binding = self.bindings[side]
        return self.call(side, "large-files", operation, cls="data", epoch=binding["endpoint_epoch"],
            binding_token=binding["token"], binding_revision=binding["revision"], **fields)

    def queue_commit(self):
        value = self.status("destination")  # Durable authenticated baseline immediately before queue.
        previous = value["job"]
        expected_job = self.checkpoint.commit_job_id
        if expected_job is not None and (previous is None or previous["id"] != expected_job):
            raise ValueError("The destination no longer reports the checkpoint's original commit job.")
        if previous is None and value["receipt"] is not None:
            raise ValueError("Publication has no original supervised commit cleanup identity.")
        if previous is not None:
            if not self.original_job_done("destination", value):
                return previous["id"]
            if value["receipt"] is None:
                raise ValueError("A completed commit needs its actual publication receipt.")
            return previous["id"]
        correlation = {"commit_run_id": self.row["run_id"]} if value.get("correlated_commit") is True else {}
        acknowledgment, _ = self.data("destination", "queue", queue={"kind": "commit", "previous_job_id": None},
                                      **correlation)
        self.endpoint("destination", acknowledgment)
        acknowledged_job = acknowledgment.get("job_id")
        if acknowledged_job is not None:
            plans.identity(acknowledged_job)
        if correlation:
            binding = self.bindings["destination"]
            derived = plans.commit_job_id(correlation["commit_run_id"], value["id"],
                                          self.context["endpoints"]["destination"]["state_id"],
                                          binding["endpoint_epoch"], binding["token"], binding["revision"])
            if acknowledged_job != derived:
                raise ValueError("The receiver did not confirm the derived commit identity.")
        value = self.status("destination")
        if value["job"] is None or acknowledged_job not in {None, value["job"]["id"]}:
            raise ValueError("The acknowledged commit has no original job identity.")
        return value["job"]["id"]

    def copy(self):
        self.source_ready()
        destination = self.status("destination")
        if destination["spec"]["source_sha256"] != self.statuses["source"]["request_sha256"]:
            raise ValueError("The endpoint source request bindings disagree.")
        for side in SIDES:
            if side not in self.checkpoint.cleaned:
                self.binding(side, intent=self.context["endpoints"][side]["binding"]["intent_sha256"])
                if self.bindings[side]["phase"] != "active":
                    raise ValueError("Copy needs both originally confirmed active bindings.")
        if self.checkpoint.commit_job_id is None and self.receipt is None and not destination["publication_committed"]:
            for side in SIDES:
                while True:
                    reserved, _ = self.data(side, "reserve")
                    self.endpoint(side, reserved)
                    if reserved.get("reservation", {}).get("reserved") is True:
                        break
                    self.wait()
            bound, _ = self.data("destination", "bind", header=self.header)
            self.endpoint("destination", bound)
            while bound["approval_stage"] is not None:
                self.wait()
                bound = self.status("destination")
            block_hasher = sha256()
            for index in range(self.header["block_count"]):
                page, _ = self.call("source", "large-files", "blocks", offset=index, limit=1)
                if set(page) != {"blocks", "next_offset"} or not isinstance(page["blocks"], list) or len(page["blocks"]) != 1:
                    raise ValueError("The original source block page is incomplete.")
                block = storage._record(page["blocks"][0], index, storage._block_size(self.header, index))
                if page["next_offset"] != (index + 1 if index + 1 < self.header["block_count"] else None):
                    raise ValueError("The source block order changed.")
                block_hasher.update(storage.block_line(block))
                body = {"export_id": self.header["export_id"], "export_request_sha256": self.header["request_sha256"], "header": self.header, "block": block}
                if index in self.checkpoint.checked:
                    saved, valid = self.checkpoint.checked[index]
                    if saved != block:
                        raise ValueError("The original checkpoint block differs from the current source.")
                else:
                    observed, _ = self.data("destination", "verify-block", index=index, expected=block, body=body)
                    if set(observed) != {"valid"} or type(observed["valid"]) is not bool:
                        raise ValueError("Invalid original destination block observation.")
                    valid = observed["valid"]
                    self.progress["blocks_checked"] += 1
                if valid or index in self.checkpoint.written:
                    continue
                def read_result(value, data):
                    if value != {"block": block} or len(data) != block["size"] or sha256(data).hexdigest() != block["sha256"]:
                        raise ValueError("The source block differs from its immutable reference.")
                received, data = self.data("source", "block-read", index=index, body=body, validate=read_result)
                written, _ = self.data("destination", "block-write", index=index, expected=block, body=body, payload=data)
                del data  # No payload is journaled or spooled by the controller.
                if written != {"block": block}:
                    raise ValueError("The destination did not acknowledge the original block.")
                self.progress["blocks_copied"] += 1
                self.progress["bytes_copied"] += block["size"]
            if block_hasher.hexdigest() != self.header["blocks_sha256"]:
                raise ValueError("The complete source block metadata digest differs.")
        job_id = self.queue_commit()
        while True:
            destination = self.status("destination")
            if self.original_job_done("destination", destination, required=True, job_id=job_id) and self.receipt is not None:
                break
            self.wait()
        for side in SIDES:
            value = self.status(side)
            prior = self.checkpoint.cleaned.get(side)
            if prior is None:
                self.binding(side, intent=self.bindings[side]["intent_sha256"], control=True)
                binding = self.bindings[side]
                cleaned, _ = self.call(side, "large-files", "cleanup", cls="cleanup", epoch=binding["endpoint_epoch"],
                    binding_token=binding["token"], binding_revision=binding["revision"])
                self.endpoint(side, cleaned)
                value = self.status(side)
            elif any(prior.get(key) != value.get(key) for key in ("id", "version", "spec", "epoch", "header", "receipt")):
                raise ValueError("The destination or source no longer matches the original cleanup receipt.")
            if value["state"] != "cleaned" or value["reserved_bytes"] != 0 or not self.original_job_done(side, value):
                raise ValueError("The original endpoint cleanup is not confirmed.")
            self.cleaned.add(side)
        return self.result("copy-completed")

    def result(self, phase):
        proofs = {}
        for side in SIDES:
            endpoint, binding = self.context["endpoints"][side], self.bindings[side]
            proofs[side] = {key: endpoint[key] for key in ("node_id", "endpoint_id", "state_id", "proposal_sha256")}
            proofs[side].update(epoch=binding["endpoint_epoch"], token=binding["token"], revision=binding["revision"],
                proof="endpoint-quiescent" if side in self.cleaned else "binding-confirmed")
        return {"version": 1, "phase": phase, "run_id": self.row["run_id"], "controller_id": self.row["controller_id"],
            "controller_epoch": self.definition["controller_epoch"], "authority_state_id": self.definition["authority_state_id"],
            "manifest_sha256": self.definition["manifest_sha256"], "intent_sha256": self.definition["intent_sha256"],
            "header": self.header, "receipt": self.receipt, "progress": dict(self.progress),
            "endpoints": {side: {"status": self.statuses[side], "binding": self.bindings[side]} for side in SIDES},
            "endpoint_proofs": proofs}

    def observe_pending_commit(self):
        handle = self.checkpoint.pending_commit
        if handle is None:
            return
        with self.runtime.transaction() as db:
            descriptor = state.guard_pending_commit(db, self.ticket, handle)
        endpoint = self.context["endpoints"]["destination"]
        request = {"action": "large-files", "protocol_version": 2, "operation": "status",
                   "request_id": endpoint["endpoint_id"], "expected_state_id": endpoint["state_id"]}
        value, body = self.client.rpc(descriptor["peer_node_id"], request)
        if body:
            raise ValueError("A commit observation must be metadata only.")
        self.endpoint("destination", value)
        with self.runtime.transaction() as db:
            state.record_commit_observation(db, self.ticket, handle, value)

    def observe_pending_cleanup(self):
        pending = self.checkpoint.pending_cleanup
        if pending is None:
            return
        handle, prior = pending
        with self.runtime.transaction() as db:
            descriptor = state.guard_pending_cleanup(db, self.ticket, handle)
            side = next(side for side, endpoint in self.context["endpoints"].items()
                        if endpoint["node_id"] == descriptor["peer_node_id"])
            binding = state._current_binding(db, self.row, side)
        original = descriptor["request"]
        request = {"action": "large-files", "protocol_version": 2, "operation": "status",
                   "request_id": original["request_id"], "expected_state_id": original["expected_state_id"]}
        value, body = self.client.rpc(descriptor["peer_node_id"], request)
        if body:
            raise ValueError("A cleanup observation must be metadata only.")
        self.endpoint(side, value)
        if not self.original_job_done(side, value, required=True):
            raise ValueError("The original endpoint job has not drained.")
        with self.runtime.transaction() as db:
            state.record_cleanup_observation(db, self.ticket, handle, value, prior)
        self.checkpoint.cleaned[side] = value
        self.bindings[side] = binding

    def observe_pending_block(self):
        handle = self.checkpoint.pending_block
        if handle is None:
            return
        with self.runtime.transaction() as db:
            descriptor = state.guard_pending_block(db, self.ticket, handle)
        request = dict(descriptor["request"], operation="verify-block")
        observed, body = self.client.rpc(descriptor["peer_node_id"], request)
        if body or not isinstance(observed, dict) or set(observed) != {"valid"} or type(observed["valid"]) is not bool:
            raise ValueError("The receiver did not confirm the original block verification.")
        block = descriptor["body"]["block"]
        with self.runtime.transaction() as db:
            state.record_block_observation(db, self.ticket, handle, {"block": block, "valid": observed["valid"]})
        if observed["valid"]:
            self.checkpoint.written[block["index"]] = block
            self.progress["blocks_copied"] += 1
            self.progress["bytes_copied"] += block["size"]


def execute(runtime, ticket, client, *, pause=time.sleep):
    flow = Flow(runtime, ticket, client, pause)
    try:
        flow.observe_pending_commit()
        flow.observe_pending_block()
        flow.observe_pending_cleanup()
        return flow.enroll() if flow.definition["purpose"] == "enrollment" else flow.copy()
    except BaseException as error:
        flow.fence(error)
        raise
