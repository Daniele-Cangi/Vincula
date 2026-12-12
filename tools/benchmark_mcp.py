# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the reproducible native CPU benchmark from an installed Vincula MCP profile."""

import argparse
import asyncio
from base64 import b64encode
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from statistics import median
from time import monotonic
from uuid import uuid4

from benchmark_cpu import BOUNDS, PASSES


EXPECTED = (78498, 70435, 67883)
ORDERS = ("SLD", "DSL", "LDS")
COPY_ORDERS = ("DC", "CD", "DC")
ACTIVE = {"pending", "queued", "running", "stopping", "unconfirmed"}
FILES = ("benchmark_cpu.py", "benchmark_parallel.py")
SETUP = """
import base64, csv, json, os, pathlib, re, subprocess, sys, tempfile
bundle = json.loads(sys.argv[1])
folder = pathlib.Path(tempfile.mkdtemp(prefix='vincula-mcp-bench-', dir=sys.argv[4] or None)).resolve()
if os.name == 'nt' and sys.argv[4]:
    # SSH can publish with an elevated token of the worker account. Give both
    # tokens the same inherited access to this new, dedicated fixture only.
    system = pathlib.Path(os.environ['SystemRoot']) / 'System32'
    options = dict(capture_output=True, check=True, timeout=8, creationflags=subprocess.CREATE_NO_WINDOW)
    identity = subprocess.run([str(system / 'whoami.exe'), '/user', '/fo', 'csv', '/nh'], **options)
    sid = next(csv.reader(identity.stdout.decode('ascii', 'replace').splitlines()))[1]
    if not re.fullmatch(r'S-1-[0-9]+(?:-[0-9]+)+', sid):
        raise ValueError('The fixture owner could not be verified.')
    subprocess.run([str(system / 'icacls.exe'), str(folder), '/grant', f'*{sid}:(OI)(CI)M'], **options)
for name, data in bundle.items():
    (folder / name).write_bytes(base64.b64decode(data, validate=True))
for part, (start, end) in enumerate(json.loads(sys.argv[2])):
    value = dict(index=part, start=start, end=end, passes=int(sys.argv[3]), padding='')
    value['padding'] = 'x' * (262144-len(json.dumps(value,separators=(',',':')).encode('ascii')))
    (folder / f'input-{part}.json').write_bytes(json.dumps(value,separators=(',',':')).encode('ascii'))
if sys.argv[4]:
    for case in range(6):
        (folder / f'copy-{case}').mkdir()
print(json.dumps(str(folder)))
"""
CLEANUP = """
import pathlib, shutil, sys, tempfile
folder = pathlib.Path(sys.argv[1])
if (folder.parent != pathlib.Path(sys.argv[2] or tempfile.gettempdir()).resolve()
        or not folder.name.startswith('vincula-mcp-bench-') or folder.is_symlink()):
    raise ValueError('Refusing to remove a directory outside the benchmark fixture.')
shutil.rmtree(folder)
"""


def input_bytes(part):
    start, end = BOUNDS[part]
    data = dict(index=part, start=start, end=end, passes=PASSES, padding="")
    raw = json.dumps(data, separators=(",", ":")).encode("ascii")
    data["padding"] = "x" * (262144 - len(raw))
    return json.dumps(data, separators=(",", ":")).encode("ascii")


def verify_parts(results, hashes):
    actual = []
    for result in results:
        parts, inputs = result["parts"], result["inputs"]
        if len(parts) != len(inputs):
            raise ValueError("Benchmark report is missing input receipts.")
        for part, source in zip(parts, inputs, strict=True):
            index = part["index"]
            if (type(index) is not int or index not in range(3)
                    or part != dict(index=index, start=BOUNDS[index][0], end=BOUNDS[index][1],
                                    passes=PASSES, primes=EXPECTED[index])
                    or source != dict(index=index, bytes=262144, sha256=hashes[index])):
                raise ValueError("Benchmark output differs from the fixed input or prime-count oracle.")
            actual.append(index)
    if sorted(actual) != [0, 1, 2]:
        raise ValueError("Benchmark must report exactly one result per part.")


async def call(client, tool, **fields):
    reply = await client.call_tool(tool, fields)
    if reply.is_error or not isinstance(reply.structured_content, dict):
        raise RuntimeError(f"{tool} failed: {str(reply.content)[:300]}")
    return reply.structured_content


async def check_idle(client, nodes):
    deadline = monotonic() + 15
    while True:
        states = await asyncio.gather(*(call(client, "get_node_resources", node_id=node["node_id"]) for node in nodes),
                                      return_exceptions=True)
        unavailable = []
        for node, state in zip(nodes, states, strict=True):
            if isinstance(state, asyncio.CancelledError):
                raise state
            if isinstance(state, Exception):
                unavailable.append(f"{node['label']} resources unavailable: {state}")
            elif not state["worker"] or not state["worker"]["fresh"]:
                unavailable.append(f"{node['label']} has no fresh heartbeat")
            elif state["claims"] or any(state["job_counts"].get(job, 0) for job in ACTIVE):
                unavailable.append(f"{node['label']} has work in progress")
        if not unavailable:
            return {node["node_id"]: state for node, state in zip(nodes, states, strict=True)}
        if monotonic() >= deadline:
            raise RuntimeError("Cannot start benchmark: " + ", ".join(unavailable))
        await asyncio.sleep(.8)


async def execute(client, node, state, tail, receipt, cores, timeout=130):
    job = dict(node_id=node["node_id"], job_id=str(uuid4()), expected_state_id=state["state_id"])
    receipt.update(job, label=node["label"], state="submitting")
    python = ["py.exe", "-3"] if node["os_family"] == "windows" else ["python3"]
    started = monotonic()
    result = await call(client, "execute_process", **job, argv=[*python, "-I", "-B", *tail], timeout_seconds=timeout,
                        resources={"cpu_millis": 1000 * cores, "memory_bytes": 64 * 1024**2 * cores})
    while True:
        receipt.update(state=result["state"], exit_code=result["exit_code"])
        if result["state"] not in ACTIVE or result["state"] == "unconfirmed":
            receipt["elapsed_s"] = monotonic() - started
            if result["state"] != "completed" or result["exit_code"] != 0:
                raise RuntimeError(f"Benchmark job {job['job_id']} ended in {result['state']} with exit {result['exit_code']}.")
            return result["stdout"]["text"]
        if monotonic() - started > timeout + 45:
            raise TimeoutError(f"No final receipt for {job['job_id']}.")
        await asyncio.sleep(.35)
        result = await call(client, "read_process", **job)


async def copy_part(client, source, destination, part, digest, report):
    transfer_id = str(uuid4())
    report.update(transfer_id=transfer_id, part=part, state="requested")
    start = monotonic()
    receipt = await call(client, "transfer_file", transfer_id=transfer_id, source=source, destination=destination,
                         expected_sha256=digest)
    incoming = receipt["destination"]
    result = incoming["result"] or {}
    report.update(elapsed_s=monotonic() - start, state=incoming["state"], node_id=destination["node_id"],
                  bytes=result.get("size"), sha256=result.get("sha256"))
    if incoming["state"] != "completed" or result.get("sha256") != digest or result.get("size") != 262144:
        raise RuntimeError(f"Transfer {transfer_id} has no verified publication receipt.")


async def run_part(client, node, state, argv, receipt, cores, copy=None):
    if copy:
        await copy_part(client, *copy)
    return await execute(client, node, state, argv, receipt, cores)


async def campaign(client, selectors, rounds, report, copy_roots=None):
    inventory = (await call(client, "list_nodes"))["nodes"]
    index = {name: node for node in inventory for name in (node["node_id"], *node["aliases"])}
    nodes = [index[selector] for selector in selectors]
    if len({node["node_id"] for node in nodes}) != 3 or any(
            node["availability"] != "available" or node["os_family"] not in {"linux", "windows"} for node in nodes):
        raise ValueError("Select three distinct, available desktop nodes.")
    states = await check_idle(client, nodes)
    report["admission"] = {key: value["policy"] for key, value in states.items()}
    roots = {}
    for node, specification in zip(nodes, copy_roots or [""] * 3, strict=True):
        if copy_roots:
            alias, separator, directory = specification.partition("=")
            grants = await call(client, "list_file_roots", node_id=node["node_id"])
            kind = PureWindowsPath if node["os_family"] == "windows" else PurePosixPath
            if (not separator or not kind(directory).is_absolute()
                    or not any(root["alias"] == alias and root["writable"] for root in grants["roots"])):
                raise ValueError(f"Select an existing writable grant and absolute path on {node['label']}.")
            roots[node["node_id"]] = (alias, kind(directory))
    programs = {name: Path(__file__).with_name(name).read_bytes() for name in FILES}
    hashes = [sha256(input_bytes(part)).hexdigest() for part in range(3)]
    report["program_sha256"] = {name: sha256(value).hexdigest() for name, value in programs.items()}
    report["input_sha256"] = hashes
    # Inputs are deterministic and generated by the destination, keeping argv bounded on Windows.
    encoded = json.dumps({name: b64encode(content).decode("ascii") for name, content in programs.items()})
    folders = {}
    for node in nodes:
        entry = {}
        report["setup"].append(entry)
        node_id = node["node_id"]
        directory = str(roots[node_id][1]) if copy_roots else ""
        value = await execute(client, node, states[node_id], ["-c", SETUP, encoded, json.dumps(BOUNDS), str(PASSES), directory],
                              entry, 1, 25)
        path = PureWindowsPath if node["os_family"] == "windows" else PurePosixPath
        folder = path(json.loads(value))
        if (not folder.is_absolute() or not folder.name.startswith("vincula-mcp-bench-")
                or copy_roots and folder.parent != roots[node_id][1]):
            raise RuntimeError("Node returned an invalid benchmark fixture directory.")
        folders[node_id] = folder
        entry["fixture"] = str(folder)
    primary = nodes[0]
    local = folders[primary["node_id"]]
    digest = report["program_sha256"][FILES[0]]
    for order in (COPY_ORDERS if copy_roots else ORDERS)[:rounds]:
        for mode in order:
            states = await check_idle(client, nodes)
            copies = {}
            if mode == "S":
                calls = [(primary, [str(local / FILES[0]), "--data", str(local), "--parts", "0", "1", "2"], 1)]
            elif mode == "L":
                calls = [(primary, [str(local / FILES[1]), "--program", str(local / FILES[0]),
                                    "--data", str(local), "--expected-sha256", digest], 3)]
            else:
                calls = []
                for part, node in enumerate(nodes):
                    node_id = node["node_id"]
                    folder = data_folder = folders[node_id]
                    if mode == "C" and part:
                        data_folder = folder / f"copy-{len(report['cases'])}"
                        filename = f"input-{part}.json"
                        source = dict(node_id=primary["node_id"], root=roots[primary["node_id"]][0],
                                      path=f"{local.name}/{filename}")
                        dest = dict(node_id=node_id, root=roots[node_id][0], path=f"{folder.name}/{data_folder.name}/{filename}")
                        copies[node_id] = (source, dest, part, hashes[part], {})
                    calls.append((node, [str(folder / FILES[0]), "--data", str(data_folder), "--parts", str(part)], 1))
            receipts = [{} for _ in calls]
            case = {"mode": mode, "jobs": receipts}
            if copies:
                case["transfers"] = [copy[-1] for copy in copies.values()]
            report["cases"].append(case)
            started = monotonic()
            outputs = await asyncio.gather(*(run_part(client, node, states[node["node_id"]], argv, result, cores,
                                                      copies.get(node["node_id"]))
                                             for (node, argv, cores), result in zip(calls, receipts, strict=True)),
                                           return_exceptions=True)
            case["elapsed_s"] = monotonic() - started
            for result, output in zip(receipts, outputs, strict=True):
                if isinstance(output, Exception):
                    result["error"] = str(output)
                else:
                    result["result"] = json.loads(output)
            if any("error" in result for result in receipts):
                raise RuntimeError(f"Benchmark case {mode} failed. Inspect its saved job receipts.")
            metrics = [result["result"] for result in receipts]
            verify_parts(metrics[0]["children"] if mode == "L" else metrics, hashes)
            case["verified"] = True
    report["medians_s"] = {mode: median(case["elapsed_s"] for case in report["cases"] if case["mode"] == mode)
                           for mode in ("DC" if copy_roots else "SLD")}
    for node in nodes:
        node_id = node["node_id"]
        state = (await check_idle(client, [node]))[node_id]
        entry = {}
        report["cleanup"].append(entry)
        directory = str(roots[node_id][1]) if copy_roots else ""
        await execute(client, node, state, ["-c", CLEANUP, str(folders[node_id]), directory], entry, 1, 25)


async def main():
    import tomllib

    from mcp import Client, StdioServerParameters

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path.home() / ".codex/config.toml")
    parser.add_argument("--nodes", nargs=3, required=True, metavar="NODE", help="Use the local comparison node first.")
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=3)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--copy-roots", nargs=3, metavar="ALIAS=PATH",
                        help="Compare distributed runs with and without copying inputs from the first node.")
    args = parser.parse_args()
    profile = tomllib.loads(args.config.read_text(encoding="utf-8-sig"))["mcp_servers"]["vincula"]
    env = dict(os.environ, **profile.get("env", {}))
    report = {"schema_version": 1, "setup": [], "cases": [], "cleanup": []}
    with args.report.open("x", encoding="utf-8") as destination:
        try:
            async with Client(StdioServerParameters(command=profile["command"], args=profile["args"], env=env),
                              read_timeout_seconds=18) as client:
                try:
                    await campaign(client, args.nodes, args.rounds, report, args.copy_roots)
                except Exception as error:
                    report["error"] = str(error)
                    raise
        except Exception as error:
            report.setdefault("error", str(error))
            raise
        finally:
            json.dump(report, destination, indent=2)
            destination.write("\n")


if __name__ == "__main__":
    asyncio.run(main())
