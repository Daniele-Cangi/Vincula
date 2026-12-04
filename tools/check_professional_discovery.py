# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise the actual Core and Discovery CLI using only isolated loopback state."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4


CORE = Path(__file__).resolve().parents[1] / "agent" / "professional.py"
sys.path.insert(0, str(CORE.parent))
from node_registry import DiscoveryLink
from node_ssh import DiscoveryAuthorizationError, require_discovery_authorization


def run(argv, *, secret=None, expected=0):
    child = subprocess.run(argv, input=secret, capture_output=True, encoding="utf-8", timeout=20)
    if child.returncode != expected:
        raise RuntimeError(f"Unexpected exit {child.returncode}: {child.stderr.strip()}")
    return json.loads(child.stdout) if expected == 0 else child.stderr


def trial(python, root):
    controller, node = root / "controller", root / "node"
    mirror = root / "mirror.sqlite"
    for_catalog = root / "catalog-fixture.json"
    for_catalog.write_text('{"fixture":"catalog untouched"}', encoding="utf-8")
    initial_catalog = for_catalog.read_bytes()
    discovery = [str(python), "-I", "-X", "utf8", "-m", "vincula_discovery"]
    core = [sys.executable, "-X", "utf8", str(CORE), "--discovery-python", str(python),
            "--controller-state", str(controller)]
    log = root / "ready.jsonl"
    with log.open("wb") as output:
        server = subprocess.Popen([*discovery, "run", "--role", "controller", "--loopback", "--duration", "55",
                                  "--state-dir", str(controller)], stdout=output, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 14
            while time.monotonic() < deadline and server.poll() is None:
                if '"listening"' in log.read_text(encoding="utf-8"):
                    break
                time.sleep(0.06)
            else:
                raise RuntimeError("Isolated Discovery controller did not become ready.")
            start = time.monotonic()
            pairing = run([*core, "pair-start"])
            session = pairing["session_id"]
            assert run([*core, "pair-status", "--session", session])["state"] == "waiting"
            handoff = run([*discovery, "setup", "--loopback", "--activation-stdin", "--no-service",
                           "--state-dir", str(node)], secret=pairing["activation"]["qr_text"] + "\n")
            paired = run([*core, "pair-status", "--session", session])
            node_id = paired["node_id"]
            assert paired["state"] == "associated" and node_id == handoff["node_id"]
            elapsed = time.monotonic() - start
            sync = [*core, "sync", "--mirror", str(mirror)]
            first = run(sync)
            assert first["nodes"][0]["endpoint"] == {
                "address": "127.0.0.1", "family": 4,
                "source": "authenticated_discovery_connection", "usable_for_execution": False,
            }
            run([*discovery, "register", "--state-dir", str(node), "--source", "127.0.0.2"])
            moved = run(sync)
            assert moved["nodes"][0]["node_id"] == node_id
            assert moved["nodes"][0]["endpoint"]["address"] == "127.0.0.2"
            assert [event["type"] for event in moved["changes"]] == ["endpoint_changed"]
            assert run(sync)["changes"] == []
            artifact = root / "_release-manifest.json"
            payload = root / "fixture.txt"
            payload.write_bytes(b"release fixture with no executable content")
            artifact.write_text(json.dumps({"files": {"fixture.txt": {
                "sha256": sha256(payload.read_bytes()).hexdigest()}}}), encoding="utf-8")
            digest = sha256(artifact.read_bytes()).hexdigest()
            inputs = ["--node", node_id, "--release", "test", "--release-dir", str(artifact.parent),
                      "--approved-sha256", digest]
            grant = run([*core, "runtime-prepare", *inputs])
            grant_file = root / "grant.json"
            grant_file.write_text(json.dumps(grant), encoding="utf-8")
            use = [*core, "runtime-authorize", *inputs, "--grant", str(grant_file), "--operation", str(uuid4())]
            receipt = run(use)
            assert receipt["status"] == "authorized" and run(use) == receipt
            binding = DiscoveryLink(paired["controller_id"], node_id, python, controller)
            require_discovery_authorization(binding)
            run([*discovery, "revoke", "--state-dir", str(controller), "--node-id", node_id])
            try:
                require_discovery_authorization(binding)
            except DiscoveryAuthorizationError as error:
                assert "revoked in Discovery" in str(error)
            else:
                raise AssertionError("The previous Core route is still authorized after revocation.")
            revoked = run(sync)
            assert revoked["nodes"][0]["authorization"] == "revoked" and revoked["nodes"][0]["endpoint"] is None
            assert [event["type"] for event in revoked["changes"]] == ["provisioning_consumed", "revoked"]
            assert run(sync)["changes"] == []
            assert "revoked" in run(use, expected=1)
            assert for_catalog.read_bytes() == initial_catalog
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=10)
    return {"association_seconds": round(elapsed, 2), "endpoint_changed_same_uuid": True,
            "mirror_event_duplicates": 0, "same_provisioning_receipt": True,
            "revoked_provisioning_denied": True, "revoked_core_route_denied": True,
            "fixture_catalog_unchanged": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discovery-python", required=True, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="core-professional-isolated-") as directory:
        print(json.dumps(trial(args.discovery_python.absolute(), Path(directory)), sort_keys=True))


if __name__ == "__main__":
    main()
