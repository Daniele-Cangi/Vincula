# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Resolve the Core pairing peer using the installed Discovery runtime."""

import json
from pathlib import Path
import sys

# These are the Discovery 0.13 setup primitives. Keep the compatibility
# boundary in this process, which runs under the selected Discovery Python.
from vincula_discovery.bootstrap import bootstrap_exchange, decode_code, eligible_links, find_endpoints
from vincula_discovery.credential import load_credential, tls_context
from vincula_discovery.daemon import diagnostics
from vincula_discovery.enrollment import Controller, exchange, load_controller, save_controller


def associate(state, approved_address, code, *, loopback):
    controller_id, fingerprint, token = decode_code(code)
    credential = load_credential(state)
    configured = load_controller(state, credential.node_id)
    if configured is not None and (configured.pin.node_id, configured.pin.fingerprint) != (controller_id, fingerprint):
        raise ValueError("The Discovery profile belongs to a different controller.")
    if configured is not None and configured.managed:
        # A managed profile has a locally configured route. Preserve it.
        candidates = [(configured.host, configured.port, None)]
    else:
        candidates = find_endpoints(controller_id, eligible_links(loopback=loopback))

    for host, port, source in candidates:
        if host != approved_address:
            continue
        try:
            if configured is None:
                joined = bootstrap_exchange(state, controller_id, fingerprint, token, host, port, source)
            else:
                # The existing association can prove its identity again when
                # the selected interface changes or an offer is retried.
                target = Controller(configured.pin, host, port, configured.managed)
                context = tls_context(state, credential, server=False, trusted=target.pin.certificate)
                joined = exchange(target, context, {"action": "verify", "node_id": credential.node_id}, source)
                save_controller(state, credential.node_id, target, update_endpoint=True)
        except OSError:
            continue
        if joined != {"status": "associated", "node_id": credential.node_id}:
            raise ValueError("Discovery did not confirm the receiver identity.")
        diagnostics(state, "node", "associated", message="Associazione riuscita.")
        return {"controller_id": controller_id, "node_id": credential.node_id, "address": host}
    raise ValueError("Discovery could not authenticate the controller at the approved address.")


if __name__ == "__main__":
    address, code = json.loads(sys.stdin.buffer.read(512))
    print(json.dumps(associate(Path(sys.argv[1]), address, code, loopback="--loopback" in sys.argv[2:])))
