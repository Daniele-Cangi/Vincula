# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Persistent Linux I/O executor, separate from the ordinary CPU job pool.

Only trusted Core hooks instantiate this owner. No wire cleanup/attestation,
PID adoption, TTL release or invented endpoint/relay reconciliation occurs here.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
import re
import subprocess
import sys
import time
from uuid import UUID


@dataclass
class _Record:
    ticket: dict
    future: object = None
    owner: object = None
    controller_lock: object = None
    controller_manager: object = None
    observing: bool = False
    error_type: object = None


class Unconfirmed(RuntimeError):
    def __init__(self, runtime):
        super().__init__("Original copy I/O owners or executor cleanup remain unconfirmed.")
        self.runtime = runtime


class Runtime:
    def __init__(self, runtime, worker_fd, generation, helpers_sha256):
        if runtime.WINDOWS or not sys.platform.startswith("linux"):
            raise ValueError("The I/O authority pool is qualified only for Linux.")
        if type(worker_fd) is not int or worker_fd < 0 or str(UUID(generation)) != generation:
            raise ValueError("Use an original worker descriptor and canonical generation.")
        if not isinstance(helpers_sha256, str) or re.fullmatch("[0-9a-f]{64}", helpers_sha256) is None:
            raise ValueError("Use the loaded helpers digest.")
        self.runtime, self.ledger = runtime, runtime.copy_io_state
        self.generation, self.helpers_sha256 = generation, helpers_sha256
        self.records, self.unavailable = {}, {}
        self.stopping, self.closed, self.executor_drained = False, False, False
        self.cursor, self.observation_cursor, self.last_error_type = "", "", None
        self.worker_fd = os.dup(worker_fd)  # Retain the exact flock description.
        try:
            self.worker_stream = os.fdopen(self.worker_fd, "rb", buffering=0)
        except BaseException:
            os.close(self.worker_fd)
            raise
        try:
            self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vincula-copy-io")
        except BaseException:
            self.worker_stream.close()
            raise

    @staticmethod
    def _close_original_channels(owner):
        process = owner["process"]
        channels = (owner["ready"], owner["writer"], process.stdin)
        seen, error = set(), None
        for channel in channels:
            if channel is None:
                error = ValueError("Original I/O channel identity is absent.")
                continue
            if id(channel) in seen:
                continue
            seen.add(id(channel))
            try:
                if not channel.closed:
                    channel.close()
                if channel.closed is not True:
                    raise ValueError("Original I/O channel closure is unconfirmed.")
            except BaseException as failure:
                error = failure
        if error is not None:
            owner["channel_cleanup_error"] = error
            raise ValueError("Original I/O channels are not fully finalized.") from None

    def _controller_lock(self, ticket):
        if self.ledger.launch_ticket(ticket["claim"]) != ticket:
            raise ValueError("The original I/O ticket differs before filesystem access.")
        root = self.runtime.ROOT / "copy-io"
        self.runtime.private_directory(root)
        self.runtime.private_directory(root / "controllers")
        return self.runtime.process_lock(root / "controllers" / (ticket["claim"]["controller_id"] + ".lock"))

    def _finish(self, ticket, receipt, outcome):
        with self.runtime.transaction() as db:
            result = self.ledger.finish_local(db, receipt, outcome)
        if outcome == "completed":
            # A verified closed flow packet is the only source of remote proof.
            self.runtime.load_adapter("copy_controller").reconcile_completed(self.runtime, ticket)
        return result

    def _stop_ticket(self, ticket):
        with self.runtime.transaction() as db:
            self.ledger.request_run_stop(db, ticket["claim"]["run_id"],
                expected_controller_epoch=ticket["claim"]["controller_epoch"],
                expected_authority_state_id=ticket["claim"]["authority_state_id"])

    def _observe_existing(self, record):
        ticket, claim = record.ticket, record.ticket["claim"]
        # A successor holds the original worker lock through worker_fd. With
        # the controller lock it can retire a reservation that never launched.
        # Once launch was authorized, require the original guardian receipt.
        with self._controller_lock(ticket):
            receipt = self.runtime.read_cleanup(claim, intent_sha256=ticket["intent_sha256"])
            if receipt is None and claim["generation"] != self.generation:
                with self.runtime.transaction() as db:
                    if self.ledger.recover_reservation(db, ticket, self.generation):
                        return True
            if receipt is None:
                return False
            with self.runtime.transaction() as db:
                outcome = self.ledger.details(db, claim["run_id"])["outcome"]
            if outcome is None and receipt["proof"] == "guardian-tree-quiescent":
                controller = self.runtime.load_adapter("copy_controller")
                try:
                    if controller.reconcile_completed(self.runtime, ticket, crash_receipt=receipt):
                        return True
                    if claim["generation"] != self.generation:
                        with self.runtime.transaction() as db:
                            if self.ledger.recover_reservation(db, ticket, self.generation, cleanup=receipt):
                                return True
                except (ValueError, TypeError, KeyError):
                    # The local slot can settle even if the flow evidence cannot.
                    pass
            self._finish(ticket, receipt, outcome or "unconfirmed")
            return True

    def _run(self, record):
        ticket, claim = record.ticket, record.ticket["claim"]
        manager, entered = self._controller_lock(ticket), False
        try:
            record.controller_manager = manager
            record.controller_lock = manager.__enter__()
            entered = True
            with self.runtime.transaction() as db:
                self.ledger.guard_launch(db, ticket)
            prepared = self.runtime.prepare_io_launch(claim)  # No SQLite lock across fsync.
            if prepared != ticket:
                raise ValueError("The durable launch ticket differs from its SQL reservation.")
            with self.runtime.transaction() as db:
                self.ledger.authorize_launch(db, ticket)
            process = None
            local_stop_observed = False
            try:
                # The fixed helper writes only its bounded result packet. Its
                # standard streams are discarded: no unbounded disk log spool.
                with self.runtime.io_program_process(claim, subprocess.DEVNULL, subprocess.DEVNULL,
                        self.worker_fd, record.controller_lock.fileno(), intent_sha256=ticket["intent_sha256"]) as process:
                    while not self.runtime.exited(process):
                        with self.runtime.transaction() as db:
                            status = self.ledger.status(db, claim["run_id"])
                        if self.stopping or status["phase"] == "stopping":
                            # stop() fences admission before committing each
                            # ticket; remember why this owner ended its guardian.
                            local_stop_observed = self.stopping
                            break
                        time.sleep(.05)
                receipt = process.io_owner["receipt"]
                with self.runtime.transaction() as db:
                    stopped = self.ledger.status(db, claim["run_id"])["stop_reason"] is not None
                if process.returncode == 0:
                    outcome = "completed"
                elif local_stop_observed or stopped:
                    outcome = "cancelled"
                else:
                    outcome = "failed"
                self._finish(ticket, receipt, outcome)
                return True
            except BaseException as error:
                owner = getattr(error, "owner", getattr(error, "io_owner", None))
                record.owner = owner
                if owner is not None and owner.get("receipt") is not None and owner.get("guardian_waited"):
                    self._close_original_channels(owner)
                    self._finish(ticket, owner["receipt"], "unconfirmed")
                    record.owner = None
                    return True
                raise
        except BaseException as error:
            record.error_type = type(error).__name__
            try:
                self._stop_ticket(ticket)
            except (OSError, ValueError):
                pass  # Changed history cannot grant cleanup or another launch.
            return False
        finally:
            if entered and record.owner is None:
                manager.__exit__(None, None, None)
                record.controller_lock = None
                record.controller_manager = None

    def _collect(self):
        for key, record in list(self.records.items()):
            if record.future is None or not record.future.done():
                continue
            try:
                settled = record.future.result()
            except BaseException as error:
                settled = False
                record.error_type = type(error).__name__
            if settled or record.observing:
                if not settled:
                    self.unavailable[key] = time.monotonic() + 1.0  # Read-only receipt observation backoff.
                del self.records[key]
            elif record.owner is None:
                # Claim0 can only finish after this ORIGINAL executor drains.
                self.last_error_type = record.error_type

    def _finish_zero(self, record):
        key, ticket = record.ticket["claim"]["run_id"], record.ticket
        with self.runtime.transaction() as db:
            status = self.ledger.status(db, key)
            if not status["local_slot_held"] or status["launch_possible"]:
                return
            receipt = dict(ticket["claim"], kind="copy-io-cleanup", protocol_version=1,
                           intent_sha256=ticket["intent_sha256"], proof="executor-drained-never-launched")
            self.ledger.finish_local(db, receipt, "cancelled")

    def _retire_idle_failures(self):
        if (self.stopping or not self.records or not any(record.error_type for record in self.records.values())
                or any(record.future is None or not record.future.done() or record.owner is not None
                       for record in self.records.values())):
            return
        # No live guardian/task can lose its PDEATHSIG parent thread. Drain the
        # ORIGINAL executor before any claim0 proof, then admit on a fresh pool.
        self.pool.shutdown(wait=True)
        self.executor_drained = True
        for record in list(self.records.values()):
            self._finish_zero(record)
        self.records.clear()
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="vincula-copy-io")
        self.executor_drained = False

    def pulse(self):
        if self.closed:
            raise ValueError("The I/O owner is already closed.")
        self._collect()
        self._retire_idle_failures()
        if self.stopping:
            return {"active": len(self.records), "stopping": True, "last_error_type": self.last_error_type}
        with self.runtime.transaction() as db:
            self.ledger.worker_seen(db, self.generation, {"version": 1, "helpers_sha256": self.helpers_sha256},
                                    expected_state_id=self.runtime.resource_policy.state_id(db))
            old = db.execute("SELECT c.document,l.intent_sha256 FROM copy_io_claims c JOIN copy_io_launches l USING(run_id) "
                             "JOIN copy_io_runs r USING(run_id) WHERE r.run_id>? AND "
                             "(c.released IS NULL OR (r.reconciled=0 AND r.outcome='completed')) "
                             "ORDER BY r.run_id LIMIT 4", (self.observation_cursor,)).fetchall()
            existing = [(json.loads(row[0]), row[1]) for row in old]
            self.observation_cursor = existing[-1][0]["run_id"] if existing else ""
            pending = db.execute("SELECT run_id FROM copy_io_runs WHERE phase='queued' AND run_id>? ORDER BY run_id LIMIT 32",
                                 (self.cursor,)).fetchall()
            if not pending:
                self.cursor = ""
            tickets = []
            for key, in pending:
                self.cursor = key
                if key in self.records:
                    continue
                row = self.ledger.details(db, key)
                try:
                    claim = self.ledger.claim_io(db, key, self.generation,
                        self.ledger.digest(row["definition"]["runtime_context"]))
                except ValueError:
                    continue
                tickets.append(self.ledger.launch_ticket(claim))
        admitted = []
        for ticket in tickets:
            key = ticket["claim"]["run_id"]
            record = _Record(ticket)
            self.records[key] = record  # Own the whole batch BEFORE any submit.
            admitted.append(record)
        observing = []
        for claim, pin in existing:
            key = claim["run_id"]
            if key not in self.records and time.monotonic() >= self.unavailable.get(key, 0.0):
                record = _Record({"claim": claim, "intent_sha256": pin}, observing=True)
                self.records[key] = record
                observing.append(record)
        for record in observing + admitted:
            try:
                record.future = self.pool.submit(self._observe_existing if record.observing else self._run, record)
            except BaseException:
                self.stop()
                raise
        return {"active": len(self.records), "stopping": False, "last_error_type": self.last_error_type}

    def stop(self):
        self.stopping = True
        for record in list(self.records.values()):
            if not record.observing:
                try:
                    self._stop_ticket(record.ticket)
                except (OSError, ValueError):
                    pass

    def _settle_owner(self, record):
        owner = record.owner
        process = owner.get("process")
        if process is None:
            return False
        try:
            if process.poll() is None:
                process.terminate()  # Original guardian, never a saved PID.
            process.wait(timeout=5)
            receipt = self.runtime.read_cleanup(record.ticket["claim"], intent_sha256=record.ticket["intent_sha256"])
            if receipt is None:
                return False
            self._close_original_channels(owner)
            self._finish(record.ticket, receipt, "unconfirmed")
            if record.controller_manager is not None:
                record.controller_manager.__exit__(None, None, None)
            record.owner = record.controller_manager = record.controller_lock = None
            return True
        except (OSError, ValueError, subprocess.SubprocessError):
            return False

    def shutdown(self):
        if self.closed:
            return
        try:
            self.stop()
            self.pool.shutdown(wait=True)
            self.executor_drained = True
            for key, record in list(self.records.items()):
                if record.owner is not None and not self._settle_owner(record):
                    raise Unconfirmed(self)
                self._finish_zero(record)
            # File object owns the descriptor identity across close failures;
            # retries never close a recycled numeric descriptor.
            self.worker_stream.close()
            if self.worker_stream.closed is not True:
                raise Unconfirmed(self)
            self.closed = True
        except Unconfirmed:
            raise
        except BaseException:
            raise Unconfirmed(self) from None
