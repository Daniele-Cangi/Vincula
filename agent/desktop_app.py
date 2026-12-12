# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Foreground desktop group owner for the GTK and WinForms applications.

stdout contains bounded status JSON lines. A stop line or stdin EOF cancels the
group on independent channels; application work/transfer locks are never used.
"""

import argparse
import asyncio
import base64
import json
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
from queue import Queue, Full
import shlex
import subprocess
import sys
from tempfile import TemporaryFile
from threading import Event, Thread
from time import monotonic
from uuid import uuid4

# Desktop peers negotiate the installed bundle's pin. The GUI catalog may
# include a newer nodes.py for owner-local features.
desktop_runtime = Path(os.environ.get("VINCULA_DESKTOP_RUNTIME") or Path(__file__).resolve().parent)
sys.path.insert(0, str(desktop_runtime))

import desktop_backend as backend
import desktop_node
import desktop_ssh
import desktop_supervisor
import node_registry
import node_ssh
import nodes

# The foreground coordinator belongs to the GUI release. Its transport and
# peer protocol still import their dependencies from the installed bundle.
coordinator_source = Path(__file__).resolve().with_name("desktop_coordinator.py")
coordinator_spec = spec_from_file_location("desktop_coordinator", coordinator_source)
desktop_coordinator = module_from_spec(coordinator_spec)
coordinator_spec.loader.exec_module(desktop_coordinator)


class _StopRequested(Exception):
    """The owner's Stop event, distinct from cancellation by an async caller."""

GROUP_UNAVAILABLE = "Gruppo non disponibile. Verifica layout, runtime desktop e collegamenti dei nodi."
RESPONSE_LIMIT = 65536
RESPONSE_TOO_LARGE = "Desktop node response too large."


def reported_engine_failure(catalog, report):
    diagnostics = {
        "engine_revoked": "Il motore ha interrotto il controllo desktop",
        "engine_portal_closed": "La sessione di condivisione del sistema grafico si è chiusa",
        "engine_input_unavailable": "Il motore non può più controllare mouse e tastiera",
        "engine_clipboard_unavailable": "La condivisione degli appunti non è più disponibile",
        "engine_peer_unavailable": "Il motore ha perso il collegamento con un altro nodo",
        "engine_snapshot_expired": "Il motore non ha confermato in tempo lo stato della condivisione",
        "engine_channel_failed": "Il canale di controllo del motore si è chiuso",
    }
    for node in report["members"]:
        status = report["nodes"][node]["status"] or {}
        reason = status.get("reason")
        if not isinstance(reason, str) or not reason.startswith("failed: "):
            continue
        code, _, peer = reason.removeprefix("failed: ").partition(":")
        if code not in diagnostics or peer and (code != "engine_peer_unavailable" or peer not in report["members"]):
            continue
        label = " ".join(catalog.get(node).label.split())[:60]
        detail = diagnostics[code]
        if peer:
            peer_label = " ".join(catalog.get(peer).label.split())[:60]
            detail = f"Il motore ha perso il collegamento con {peer_label}"
        return f"Gruppo interrotto su {label}. {detail}."
    return None


def group_failure_message(catalog, report):
    reported = reported_engine_failure(catalog, report)
    if reported:
        return reported
    for node in report["members"]:
        observation = report["nodes"][node]
        error = observation["error"]
        if error is None:
            continue
        reason = (observation["status"] or {}).get("reason")
        kind = error["kind"]
        if kind in {"timeout", "transport"}:
            detail = "il canale di controllo non risponde"
        elif reason == "expired":
            detail = "è scaduta la sessione desktop"
        elif kind == "readiness" or reason == "failed: managed component lost readiness":
            detail = "il motore desktop ha perso la disponibilità"
        else:
            detail = "il nodo non ha confermato la condivisione"
        label = " ".join(catalog.get(node).label.split())[:60]
        return f"Gruppo interrotto su {label}. {detail.capitalize()}."
    return GROUP_UNAVAILABLE


def registry(document):
    # Explicit registries need no MCP dependencies. Retain the original Windows
    # Ethernet alias while that operator-owned catalog is being migrated.
    legacy = nodes.validation_legacy()
    if sys.platform == "win32":
        config = Path(os.environ["LOCALAPPDATA"]) / "Linux Dock/ssh_config"
        legacy = node_registry.Registry("windows", (
            node_registry.Node("windows", "Windows", "windows"),
            node_registry.Node("ubuntu", "Ubuntu", "linux", route=node_registry.Route(
                "linux-dock", ("-F", str(config)), (config,), "Ethernet"))))
    elif any(row.get("legacy_route") for row in document["nodes"]):
        raise ValueError("Migrate the Linux desktop catalog to explicit SSH routes first.")
    return node_registry.from_document(document, legacy, node_ssh.EMPTY_CONFIG)


def fixed_node_command(family):
    if family == "linux":
        return 'python3 -IB "$HOME/.local/share/vincula-desktop/desktop_node.py"'
    if family != "windows":
        raise ValueError("Unsupported desktop platform.")
    source = ("import os,runpy,sys;from pathlib import Path;"
              "p=Path(os.environ['LOCALAPPDATA'])/'Vincula-Desktop'/'desktop_node.py';"
              "sys.path.insert(0,str(p.parent));sys.argv=[str(p)];runpy.run_path(str(p),run_name='__main__')")
    return 'py.exe -3 -IB -c "' + source + '"'


def legacy_linux_node_command(request):
    # Windows OpenSSH can deliver a request without forwarding stdin EOF.
    # The Linux helper sees a complete, bounded request via its usual stdin API.
    runner = ("import base64,io,runpy,sys;from pathlib import Path;"
              "p=Path.home()/'.local/share/vincula-desktop/desktop_node.py';"
              "sys.path.insert(0,str(p.parent));"
              "sys.stdin=io.TextIOWrapper(io.BytesIO(base64.b64decode(sys.argv[1],validate=True)));"
              "sys.argv=[str(p)];runpy.run_path(str(p),run_name='__main__')")
    return shlex.join(("python3", "-IB", "-c", runner, base64.b64encode(request).decode("ascii")))


class NodeRequests:
    def __init__(self, catalog):
        self.catalog = catalog
        self.children = set()

    async def __call__(self, node_id, payload):
        node = self.catalog.get(node_id)
        raw = json.dumps(payload, ensure_ascii=True, allow_nan=False).encode("ascii")
        if len(raw) > 65536:
            raise ValueError("Desktop node request too large.")
        if node_id == self.catalog.local_id:
            argv = [sys.executable, "-IB", str(desktop_runtime / "desktop_node.py")]
        else:
            if node.route is None or not node.route.configured():
                raise ValueError("A group member has no usable SSH route.")
            flags = "-T"
            # The GUI can use a pinned desktop support bundle from before
            # routes carried Core worker identities.
            core_state_id = getattr(node.route, "core_state_id", None)
            if core_state_id is not None:
                command = node_ssh.CORE_DESKTOP_COMMAND
                await asyncio.to_thread(node_ssh.require_route, node.route, "ssh", (command,))
                raw = desktop_ssh.encode({"expected_core_state_id": core_state_id, "request": payload},
                                         desktop_ssh.MAX_MESSAGE)
            elif sys.platform == "win32" and node.family == "linux":
                command = legacy_linux_node_command(raw)
                raw, flags = None, "-nT"
            else:
                command = fixed_node_command(node.family)
            argv = [str(node_ssh.executable("ssh")), flags, *node_ssh.OPTIONS, *node.route.options,
                    node.route.destination, command]
            if raw is None and len(subprocess.list2cmdline(argv)) > 30000:
                raise ValueError("Desktop request exceeds the supported Windows SSH command size.")
        if raw is None:
            # Windows OpenSSH can also leave a pipe handle open after its reply.
            with await asyncio.to_thread(TemporaryFile) as response:
                return await self.exchange(argv, raw, response)
        return await self.exchange(argv, raw)

    async def exchange(self, argv, raw, response=None):
        process = await asyncio.create_subprocess_exec(*argv,
            stdin=asyncio.subprocess.DEVNULL if raw is None else asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE if response is None else response,
            stderr=asyncio.subprocess.DEVNULL, env=node_ssh.environment(),
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
        self.children.add(process)
        try:
            # Installed peers emit a small bounded reply. A bounded reader also
            # rejects a broken peer instead of buffering arbitrary diagnostics.
            if raw is not None:
                process.stdin.write(raw)
                await process.stdin.drain()
                process.stdin.close()
            async def bounded_output():
                output = bytearray()
                while True:
                    block = await process.stdout.read(min(8192, RESPONSE_LIMIT + 1 - len(output)))
                    if not block:
                        return bytes(output)
                    output.extend(block)
                    if len(output) > RESPONSE_LIMIT:
                        raise ValueError(RESPONSE_TOO_LARGE)
            if response is None:
                output = await asyncio.wait_for(bounded_output(), timeout=30)
                await asyncio.wait_for(process.wait(), timeout=3)
            else:
                deadline = monotonic() + 30
                while process.returncode is None:
                    if os.fstat(response.fileno()).st_size > RESPONSE_LIMIT:
                        raise ValueError(RESPONSE_TOO_LARGE)
                    if monotonic() >= deadline:
                        raise asyncio.TimeoutError()
                    await asyncio.sleep(0.05)
                response.seek(0)
                output = response.read(RESPONSE_LIMIT + 1)
                if len(output) > RESPONSE_LIMIT:
                    raise ValueError(RESPONSE_TOO_LARGE)
            reply = desktop_ssh.decode(output)
            if process.returncode or not isinstance(reply, dict) or reply.get("ok") is not True:
                raise ValueError("A desktop node is unavailable, occupied or needs installation.")
            if set(reply) != {"ok", "result"} or not isinstance(reply["result"], dict):
                raise ValueError("Invalid desktop node reply.")
            return reply["result"]
        finally:
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), timeout=2)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
            self.children.discard(process)


class StatusOutput:
    """A stalled GUI reader must not block the owner's emergency-stop loop."""
    def __init__(self, stopped):
        self.stopped, self.queue = stopped, Queue(maxsize=4)
        Thread(target=self.write, name="desktop-status", daemon=True).start()

    def write(self):
        try:
            while True:
                line = self.queue.get()
                try:
                    if line is None:
                        return
                    raw = memoryview((json.dumps(line, ensure_ascii=True) + "\n").encode("ascii"))
                    while raw:
                        raw = raw[os.write(sys.stdout.fileno(), raw):]
                finally:
                    self.queue.task_done()
        except (OSError, ValueError):
            self.stopped.set()

    def send(self, state, message, complete=False):
        try:
            self.queue.put_nowait({"type": "status", "state": state, "message": message,
                                   "cleanup_complete": complete})
        except Full:
            self.stopped.set()


def watch_input(stopped):
    try:
        pending = bytearray()
        while True:
            block = os.read(sys.stdin.fileno(), 513)
            if not block:
                break
            pending.extend(block)
            while b"\n" in pending:
                index = pending.index(b"\n")
                if index > 512:
                    return
                line, pending = pending[:index], pending[index + 1:]
                if desktop_ssh.decode(line) == {"action": "stop"}:
                    return
            if len(pending) > 512:
                break
    except (OSError, ValueError, UnicodeError):
        pass
    finally:
        stopped.set()


def group_port(facts, primary):
    allowed = {}
    for node, observation in facts.items():
        preferred = observation["port"]
        ports = observation.get("allowed_ports", [preferred])
        if (not isinstance(ports, list) or not 1 <= len(ports) <= 9 or ports[0] != preferred
                or any(type(port) is not int or not 1024 <= port <= 65535 for port in ports)
                or type(preferred) is not int or len(ports) != len(set(ports))):
            raise ValueError("Invalid desktop port policy from a group member.")
        allowed[node] = ports
    available = facts[primary].get("available_ports", [facts[primary]["port"]])
    if (not isinstance(available, list) or len(available) > len(allowed[primary])
            or any(type(port) is not int or port not in allowed[primary] for port in available)):
        raise ValueError("Invalid primary desktop port inspection.")
    common = set.intersection(*(set(ports) for ports in allowed.values()))
    return next((port for port in allowed[primary] if port in common and port in available), None)


async def reconnect_nodes(path, targets, stopped):
    script = Path(__file__).resolve().with_name("nodes.py")
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-B", str(script), "--desktop-catalog",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        env=dict(os.environ, VINCULA_NODE_REGISTRY=str(path)),
        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    request = json.dumps({"action": "reconnect", "node_ids": targets}).encode("ascii")
    reply_task = asyncio.create_task(process.communicate(request))
    try:
        deadline = monotonic() + 115
        while not reply_task.done():
            if stopped.is_set():
                raise _StopRequested()
            if monotonic() >= deadline:
                raise ValueError("Il rilevamento dei nodi non ha risposto.")
            await asyncio.sleep(.05)
        raw, _ = await reply_task
        reply = json.loads(raw)
        if process.returncode or reply.get("ok") is not True:
            raise ValueError("Il rilevamento dei nodi non è disponibile.")
        return reply
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await asyncio.gather(reply_task, return_exceptions=True)


async def run(stopped, output):
    controller = transport = None
    stop_task = None
    failure_message = None
    pending = set()
    try:
        path = desktop_ssh.default_registry_path()
        before = nodes.snapshot(path)
        catalog = registry(before["registry"])
        if catalog.desktop is None or catalog.get(catalog.desktop.primary).family != "windows":
            raise ValueError("Save a desktop group with Windows as its primary first.")
        members = sorted(member.node_id for member in catalog.desktop.members)
        if catalog.local_id not in members:
            raise ValueError("Include this computer in the selected desktop group.")
        session = str(uuid4())
        requests = NodeRequests(catalog)
        async def batch(payloads, *, observations=False):
            if stopped.is_set():
                raise _StopRequested()
            tasks = [asyncio.create_task(requests(node, payloads[node])) for node in members]
            pending.update(tasks)
            try:
                while not all(task.done() for task in tasks):
                    if stopped.is_set():
                        raise _StopRequested()
                    await asyncio.sleep(0.05)
                results = await asyncio.gather(*tasks, return_exceptions=observations)
                return dict(zip(members, results))
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                pending.difference_update(tasks)
        output.send("starting", "Verifica dei nodi e dei componenti desktop installati…")
        inspection = {node: {"action": "inspect", "node_id": node} for node in members}
        facts = await batch(inspection, observations=True)
        failed = {node for node, fact in facts.items() if isinstance(fact, Exception)}
        targets = [entry["id"] for entry in before["registry"]["nodes"]
                   if entry["id"] in failed and entry["id"] != catalog.local_id and "ssh" in entry]
        if targets:
            output.send("starting", "Rilevamento dei collegamenti aggiornati per il gruppo…")
            refreshed = await reconnect_nodes(path, targets, stopped)
            if {row["state"] for row in refreshed["reconnect"]} & {"reachable", "reconnected"}:
                updated = nodes.snapshot(path)
                if updated["registry"] is None or updated["registry"]["desktop"] != before["registry"]["desktop"]:
                    raise ValueError("Il layout è cambiato durante il rilevamento.")
                before = updated
                catalog = registry(before["registry"])
                requests = NodeRequests(catalog)
                facts = await batch(inspection, observations=True)
                failed = {node for node, fact in facts.items() if isinstance(fact, Exception)}
        if failed:
            labels = ", ".join(catalog.get(node).label for node in sorted(failed))
            failure_message = "Gruppo non disponibile. Verifica non riuscita su " + labels + "."
            raise ValueError(failure_message)
        pin = desktop_ssh.implementation_digest()
        if any(row.get("node_id") != node or row.get("helper_sha256") != pin for node, row in facts.items()):
            raise ValueError("Desktop helpers differ from the installed release.")
        primary = catalog.desktop.primary
        port = group_port(facts, primary)
        if port is None:
            failure_message = "Nessuna porta Deskflow libera e autorizzata su tutti i nodi."
            raise ValueError(failure_message)
        if port != facts[primary]["port"]:
            output.send("starting", f"Porta Deskflow alternativa per questa sessione: TCP {port}.")
        proposals = {}
        for node in members:
            proposals[node] = {"action": "provision", "node_id": node, "session_id": session,
                               "desktop": before["registry"]["desktop"], "expected_revision": facts[node]["revision"]}
            if port != facts[node]["port"]:
                proposals[node]["port"] = port
        provisioned = await batch(proposals)
        if any(row.get("node_id") != node or row.get("session_id") != session or row.get("helper_sha256") != pin
               or row.get("port") != proposals[node].get("port")
               for node, row in provisioned.items()):
            raise ValueError("The provision receipt does not identify the selected node and release.")
        group = backend.GroupManifest(session, catalog.desktop.primary,
            tuple(backend.Screen(m.node_id, m.x, m.y) for m in catalog.desktop.members), catalog.desktop.clipboard,
            tuple((node, provisioned[node]["pin"]) for node in members),
            tuple((node, provisioned[node]["revision"]) for node in members))
        configured = await batch({node: {"action": "configure", "node_id": node,
                                         "group": group.to_document()} for node in members})
        revisions = dict(group.revisions)
        if stopped.is_set():
            raise _StopRequested()
        transport = desktop_ssh.DesktopSSHTransport(catalog, session, revisions, dict.fromkeys(members, pin))
        controller = desktop_coordinator.DesktopCoordinator(catalog, revisions,
            {node: [configured[node]["command"]] for node in members}, transport, session_id=session, timeout=2)
        if stopped.is_set():
            controller = None  # No coordinator operation has been scheduled.
            raise _StopRequested()
        async def emergency_stop():
            while not stopped.is_set():
                await asyncio.sleep(0.02)
            output.send("stopping", "Arresto del gruppo in corso…")
            report = await controller.stop()
            deadline = monotonic() + 6
            while not report["cleanup_complete"] and monotonic() < deadline:
                await asyncio.sleep(0.05)
                report = await controller.status()
            return report
        stop_task = asyncio.create_task(emergency_stop())
        startup = asyncio.create_task(controller.start())
        pending.add(startup)
        while not startup.done():
            if stopped.is_set():
                break
            await asyncio.sleep(0.05)
        if not stopped.is_set():
            report = await startup
            pending.discard(startup)
            if report["state"] == "failed":
                failure_message = group_failure_message(catalog, report)
                raise ValueError(failure_message)
        while not stopped.is_set():
            report = await controller.heartbeat()
            if stopped.is_set():
                break
            if report["state"] in {"failed", "stopped", "stopping"}:
                failure_message = group_failure_message(catalog, report)
                raise ValueError(failure_message)
            output.send("ready" if report["ready"] else "waiting_ready",
                        ("Gruppo attivo: mouse, tastiera e appunti verificati." if catalog.desktop.clipboard
                         else "Gruppo attivo: mouse e tastiera verificati.") if report["ready"]
                        else "In attesa dei nodi e dei consensi del desktop…")
            for _ in range(10):
                if stopped.is_set():
                    break
                await asyncio.sleep(0.05)
    except _StopRequested:
        pass
    except (OSError, ValueError, KeyError, TypeError, asyncio.TimeoutError):
        failure_message = failure_message or GROUP_UNAVAILABLE
        output.send("failed", failure_message)
    finally:
        output.send("stopping", "Arresto del gruppo in corso…")
        # Stop uses fresh purpose-bound channels, independently of a pending start
        # or heartbeat. Cancel those only after the scoped stop was attempted.
        complete = controller is None
        if controller is not None:
            stopped.set()
            report = await stop_task if stop_task is not None else await controller.stop()
            complete = report["cleanup_complete"]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        if transport is not None:
            await transport.close()
        final_message = failure_message or "Gruppo fermato."
        if not complete:
            final_message = (failure_message + " " if failure_message else "") + \
                "Arresto non confermato su tutti i nodi; le lease restano limitate."
        output.send("failed" if failure_message or not complete else "stopped", final_message, complete)
        # Bounded drain; a GUI which stopped reading cannot prevent lease cleanup.
        for _ in range(10):
            if not output.queue.unfinished_tasks:
                break
            await asyncio.sleep(0.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("run",))
    parser.parse_args()
    stopped = Event()
    output = StatusOutput(stopped)
    Thread(target=watch_input, args=(stopped,), name="desktop-stop", daemon=True).start()
    try:
        desktop_node.security.private_directory(desktop_node.home())
        with desktop_supervisor.owner_lock(desktop_node.home() / "coordinator"):
            asyncio.run(run(stopped, output))
    except (OSError, ValueError):
        output.send("failed", "Un altro coordinatore è attivo oppure il runtime desktop non è installato.", True)
        # No remote operation has been initiated before acquiring this lock.
        import time
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
