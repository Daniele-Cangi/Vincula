# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Collect one-time tickets over the existing authenticated Core connections."""

import asyncio
from contextlib import suppress
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic

import jobs
import node_ssh
import nodes
import professional
import professional_handoff as handoff
import wire_framing


async def _start(node, local_id):
    if node.node_id == local_id:
        script = Path(__file__).with_name("professional_desktop.py")
        command = [sys.executable, "-I", "-B", str(script), "serve-ticket", "--initiator", local_id]
        request = None
    else:
        route = node.route
        professional.require(route is not None and route.core_state_id is not None,
                             "Il controller deve avere una rotta Core già associata.")
        await asyncio.to_thread(node_ssh.require_route, route, "ssh", (node_ssh.CORE_RPC_COMMAND,))
        command = [node_ssh.executable("ssh"), "-T", *node_ssh.OPTIONS, *route.options,
                   route.destination, node_ssh.CORE_RPC_COMMAND]
        request = {"action": jobs.PAIRING_OFFER_ACTION, "expected_core_state_id": route.core_state_id,
                   "node_id": node.node_id}
    process = await asyncio.create_subprocess_exec(*command, env=node_ssh.environment(), limit=handoff.MAX_BODY,
                                                   stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                   stderr=asyncio.subprocess.DEVNULL,
                                                   creationflags=subprocess.CREATE_NO_WINDOW if jobs.WINDOWS else 0)
    if request is not None:
        try:
            process.stdin.write(wire_framing.pack(json.dumps(request).encode("ascii"), handoff.MAX_BODY))
        except OSError:
            await _close(process)
            raise
    return process


async def _close(process):
    process.stdin.close()  # EOF cancels this pairing without touching the controller service.
    try:
        await asyncio.wait_for(process.wait(), 5)
    except asyncio.TimeoutError:
        with suppress(ProcessLookupError):
            process.kill()
        await process.wait()


async def _ticket(node_id, process):
    line = await asyncio.wait_for(process.stdout.readline(), 35)
    result = handoff.decode(line)
    professional.require(isinstance(result, dict) and result.get("state") == "ticket"
                         and result.get("origin") == node_id,
                         f"Il controller {node_id} non ha restituito un ticket valido.")
    return handoff.validate_ticket(result["ticket"])


async def _outcome(process):
    try:
        result = handoff.decode(await asyncio.wait_for(process.stdout.readline(), handoff.SESSION_SECONDS + 45))
        if isinstance(result, dict) and result.get("state") == "active":
            return {"status": "active", "node_id": professional.identity(result["node"])}
        if isinstance(result, dict) and result.get("state") == "activation_pending":
            return {"status": "activation_pending"}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return {"status": "unconfirmed"}


async def collect_group(catalog, controllers, output, notify, *, cancelled=None):
    task = asyncio.create_task(_collect_group(catalog, controllers, output, notify))
    if cancelled is None:
        return await task

    async def watch_cancel():
        while not cancelled.is_set():
            await asyncio.sleep(.1)

    watcher = asyncio.create_task(watch_cancel())
    try:
        done, _ = await asyncio.wait((task, watcher), return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            return task.result()
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        notify("cancelled")
        return True
    finally:
        watcher.cancel()
        with suppress(asyncio.CancelledError):
            await watcher
        if not task.done():
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


async def _collect_group(catalog, controllers, output, notify):
    """Keep the original pairing channels open until the receiver answers."""
    identifiers = [professional.identity(item) for item in controllers]
    professional.require(2 <= len(identifiers) <= handoff.MAX_GROUP_CONTROLLERS
                         and len(set(identifiers)) == len(identifiers),
                         "Seleziona almeno due controller distinti.")
    registry = nodes.validate(nodes.snapshot(catalog)["registry"])
    output = Path(output).absolute()
    processes = {}
    identity = None
    started = monotonic()
    try:
        for node_id in identifiers:
            processes[node_id] = await _start(registry.get(node_id), registry.local_id)
        tickets = await asyncio.gather(*(_ticket(node_id, process) for node_id, process in processes.items()))
        remaining = max(0, int(handoff.SESSION_SECONDS - (monotonic() - started)))
        professional.require(remaining > 0, "I ticket sono scaduti durante la raccolta.")
        identity = handoff.publish_group(tickets, output)
        notify("ticket", controllers=len(tickets), expires_in=remaining)
        results = await asyncio.gather(*(_outcome(process) for process in processes.values()))
        outcomes = [dict(result, controller_id=node_id) for node_id, result in zip(processes, results)]
        active = {result["node_id"] for result in results if result["status"] == "active"}
        professional.require(len(active) <= 1, "I controller hanno pubblicato nodi Core diversi.")
        notify("group-results", controllers=outcomes)
        return all(result["status"] == "active" for result in results)
    finally:
        try:
            if identity is not None:
                with suppress(FileNotFoundError):
                    if os.path.samestat(identity, output.lstat()):
                        output.unlink()
        finally:
            await asyncio.gather(*(_close(process) for process in processes.values()))
