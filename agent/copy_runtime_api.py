# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit copy-run requests and SQL-only reads/Stop, never caller assertions.

Only the local controller captures provider/catalog/helper/endpoint context.
This wire facade cannot change policy, attest workers, acknowledge endpoints,
launch directly, assert cleanup or free a slot. A queued run is not completion.
"""
import sys

import copy_io_state as state
import large_copy_runtime
import large_copy_state as metadata
import large_transfer_plans as plans
import resource_policy

VERSION = 1
REQUEST_FIELDS = {"purpose", "expected_controller_epoch", "expected_authority_state_id", "expected_intent_sha256"}


def _fields(value, expected):
    if set(value) != set(expected):
        raise ValueError("Use the exact copy runtime operation fields.")


def _history(db, expected):
    if plans.identity(expected) != resource_policy.state_id(db):
        raise ValueError("The copy authority durable history changed.")


def _request(controller_id, fields):
    _fields(fields, REQUEST_FIELDS)
    if not isinstance(fields["purpose"], str) or fields["purpose"] not in {"enrollment", "copy"}:
        raise ValueError("Use an explicit enrollment or copy purpose.")
    plans.identity(controller_id)
    plans.identity(fields["expected_authority_state_id"])
    if type(fields["expected_controller_epoch"]) is not int or not 1 <= fields["expected_controller_epoch"] < 2**63:
        raise ValueError("Use the exact positive original controller epoch.")
    state._sha(fields["expected_intent_sha256"])


def _replay(db, run_id, controller_id, fields):
    _history(db, fields["expected_authority_state_id"])
    if not db.execute("SELECT 1 FROM copy_io_runs WHERE run_id=?", (run_id,)).fetchone():
        return None
    row = state.details(db, run_id)
    expected = {"controller_id": controller_id, "purpose": fields["purpose"],
        "controller_epoch": fields["expected_controller_epoch"], "authority_state_id": fields["expected_authority_state_id"],
        "intent_sha256": fields["expected_intent_sha256"]}
    if row["controller_id"] != controller_id or any(row["definition"][name] != value for name, value in expected.items()):
        raise ValueError("The run UUID already names a different immutable request.")
    return state.status(db, run_id)


def _new_request(db, controller_id, fields):
    row, worker = metadata._active(db, controller_id, fields["expected_controller_epoch"],
                                  fields["expected_authority_state_id"], metadata._clock())
    if row["intent_sha256"] != fields["expected_intent_sha256"]:
        raise ValueError("The exact controller intent changed.")
    current = state.worker_info(db)
    if not state.policy(db)["enabled"] or not current["fresh"] or current["generation"] != worker["generation"]:
        raise ValueError("Enable the owner policies, exact consent and current copy worker first.")
    if db.execute("SELECT 1 FROM copy_io_runs WHERE controller_id=? AND reconciled=0", (controller_id,)).fetchone():
        raise ValueError("An original unreconciled run still owns this controller.")


def info(runtime):
    configuration, registry = "configured", None
    try:
        registry = large_copy_runtime.catalog(runtime)  # Only operator-local file I/O, outside SQL.
    except FileNotFoundError:
        configuration = "configuration_missing"
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        configuration = "configuration_invalid"
    with runtime.transaction() as db:
        value = state.info(db)
        value["authority_state_id"] = resource_policy.state_id(db)
        value["metadata_policy_enabled"] = metadata.policy(db)["enabled"]
    supported = sys.platform == "linux" and runtime.WINDOWS is False
    local_ready = bool(supported and registry and value["policy"]["enabled"] and value["metadata_policy_enabled"] and value["worker"]["fresh"])
    return dict(value, configuration=configuration, authority_node_id=registry.local_id if registry else None,
        registered_nodes=[node.node_id for node in registry.nodes] if registry else [], platform_supported=supported,
        runtime_implemented=True, local_worker_ready=local_ready, operational=False, launchable=False,
        endpoint_preflight_required=True, explicit_request_required=True, automatic_crash_relaunch=False)


def dispatch(runtime, operation, protocol_version=VERSION, run_id=None, controller_id=None, **fields):
    if type(protocol_version) is not int or protocol_version != VERSION:
        raise ValueError("Unsupported copy runtime request protocol.")
    if operation == "info" and run_id is None and controller_id is None and not fields:
        return info(runtime)
    key = plans.identity(run_id)
    if operation == "read" and controller_id is None:
        _fields(fields, {"expected_authority_state_id"})
        with runtime.transaction() as db:
            _history(db, fields["expected_authority_state_id"])
            row = state.details(db, key)
            if row["definition"]["authority_state_id"] != fields["expected_authority_state_id"]:
                raise ValueError("The requested run belongs to another authority history.")
            return state.status(db, key)
    if operation == "stop" and controller_id is None:
        _fields(fields, {"expected_controller_epoch", "expected_authority_state_id"})
        with runtime.transaction() as db:
            return state.request_run_stop(db, key, **fields)
    if operation != "enqueue":
        raise ValueError("Only explicit enqueue, read and Stop are copy runtime operations.")
    _request(controller_id, fields)
    with runtime.transaction() as db:
        replay = _replay(db, key, controller_id, fields)
        if replay is not None:
            return replay  # No catalog, provider, endpoint or other RPC on replay.
        _new_request(db, controller_id, fields)
    if sys.platform != "linux" or runtime.WINDOWS is not False:
        raise ValueError("Copy execution currently requires a Linux Core authority.")
    # Root's local adapter alone performs read-only preflight and captures the
    # immutable context. No path, provider or authenticated observation is wire input.
    context = runtime.copy_controller.context(runtime, controller_id, fields["purpose"])
    with runtime.transaction() as db:
        replay = _replay(db, key, controller_id, fields)
        if replay is not None:
            return replay
        _new_request(db, controller_id, fields)
        return state.enqueue_run(db, key, controller_id, runtime_context=context, **fields)
