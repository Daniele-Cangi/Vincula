# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Core JSON ingress on private runtimes; never installs SSH or touches live nodes."""

from contextlib import closing
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import jobs


class CoreFrameTests(unittest.TestCase):
    def serve(self, raw, command=jobs.CORE_RPC_COMMAND, **binding):
        output = io.BytesIO()
        jobs.core_rpc_serve(io.BytesIO(raw), output, command, **binding)
        return json.loads(output.getvalue())

    def frame(self, request):
        raw = json.dumps(request, ensure_ascii=False).encode()
        return jobs.wire_framing.pack(raw, jobs.direct_execution.MAX_TRANSPORT_BYTES)

    def test_binary_frames_require_the_bound_state_and_current_key_before_dispatch(self):
        state, key_binding = str(uuid4()), str(uuid4())
        payload = b"\x00\xff\xfe\r\n" * 100
        request = {"action": "large-files", "operation": "block-write", "expected_core_state_id": state}
        frame = jobs.transfer_wire.pack(request, payload)

        def receive(metadata, *, bound=state):
            output = io.BytesIO()
            jobs.core_rpc_serve(io.BytesIO(metadata), output, jobs.node_ssh.CORE_TRANSFER_COMMAND,
                               state_id=bound, key_binding=key_binding)
            return jobs.transfer_wire.read(io.BytesIO(output.getvalue()))

        def dispatch(runtime, **fields):
            self.assertIs(runtime, jobs.LOCAL_RUNTIME)
            self.assertEqual(jobs._EXPECTED_CORE_STATE.get(), state)
            self.assertEqual(fields, {"operation": "block-write", "payload": payload})
            return {"stored": True}, b""

        with patch.object(jobs, "_bound_controller", return_value=str(uuid4())) as authorize, \
                patch.object(jobs.large_files, "dispatch", side_effect=dispatch) as endpoint:
            wrong, _ = receive(frame, bound=str(uuid4()))
            self.assertIn("state changed", wrong["error"])
            authorize.assert_not_called()
            self.assertEqual(receive(frame + frame), ({"result": {"stored": True}}, b""))
            authorize.assert_called_once_with(key_binding)
            corrupt = frame[:-1] + b"\x01"
            self.assertIn("SHA-256", receive(corrupt)[0]["error"])
            authorize.side_effect = ValueError("The grant was withdrawn")
            self.assertIn("withdrawn", receive(frame)[0]["error"])
            endpoint.assert_called_once()
            self.assertIsNone(jobs._EXPECTED_CORE_STATE.get())

    def test_desktop_inspection_checks_key_and_exact_database_state_before_opening_desktop(self):
        state, key = str(uuid4()), str(uuid4())
        request = {"action": "desktop-inspect", "expected_core_state_id": state}
        info = {"node_id": str(uuid4()), "state_id": state}
        with patch.object(jobs, "_bound_controller") as bound, \
                patch.object(jobs, "_core_node_info", return_value=info) as identity, \
                patch.object(jobs, "_core_desktop_inspect", return_value={"desktop": {"state": "verified"}}) as inspect:
            for candidate, pin in ((request, None), (request, str(uuid4())),
                                   ({**request, "argv": ["arbitrary"]}, state)):
                with self.subTest(candidate=candidate, pin=pin):
                    self.assertIn("error", self.serve(self.frame(candidate), state_id=pin, key_binding=key))
            inspect.assert_not_called()
            identity.assert_not_called()
            bound.side_effect = ValueError("The binding was withdrawn.")
            self.assertIn("error", self.serve(self.frame(request), state_id=state, key_binding=key))
            identity.assert_not_called()
            bound.side_effect = None
            identity.return_value = {**info, "state_id": str(uuid4())}
            self.assertIn("error", self.serve(self.frame(request), state_id=state, key_binding=key))
            inspect.assert_not_called()
            identity.return_value = info
            self.assertEqual(self.serve(self.frame(request), state_id=state, key_binding=key),
                             {"result": {"desktop": {"state": "verified"}}})
            inspect.assert_called_once_with(info, core_catalog=None)

    def test_paired_desktop_refuses_foreign_grants_states_and_unsealed_commands(self):
        node, state, grant = [str(uuid4()) for _ in range(3)]
        binding = {"mode": "control", "node_id": node}
        entry = {"expected_core_state_id": state, "binding": binding}
        prepared = {"name": "engine", "argv": ["owner-managed"]}
        outcomes = []

        def control(source, output, directory, catalog, *, mode, initial_binding, authorize, session_layout):
            self.assertEqual((mode, initial_binding), ("control", binding))
            authorize({"action": "prepare", "plan": {"commands": [prepared]}})
            outcomes.append("matched")
            with self.assertRaisesRegex(ValueError, "prepared managed command"):
                authorize({"action": "prepare", "plan": {"commands": [{"argv": ["different"]}]}})
            outcomes.append("rejected")

        def installed(path):
            if Path(path).name == "desktop_node.py":
                def command(actual_binding, actual_grant):
                    self.assertEqual((actual_binding, actual_grant), (binding, grant))
                    return {"command": prepared}
                return {"paired_session": command, "catalog_path": lambda _: "catalog"}
            return {"serve": control, "default_directory": lambda: "control",
                    "default_registry_path": lambda **_: "catalog"}

        with patch.object(jobs, "_bound_controller", return_value=str(uuid4())) as bound, \
                patch.object(jobs, "_desktop_state_matches"), \
                patch.object(jobs, "_core_node_info", return_value={"node_id": node}), \
                patch.object(jobs, "_desktop_script", side_effect=lambda name: Path(name)), \
                patch.object(jobs, "_desktop_deployment"), \
                patch.object(jobs.runpy, "run_path", side_effect=installed) as load:
            for pinned, key in ((None, grant), (str(uuid4()), grant), (state, None)):
                output = io.BytesIO()
                jobs.core_desktop_serve(io.BytesIO(self.frame(entry)), output, None, pinned, key)
                self.assertIn(b'"ok": false', output.getvalue())
            load.assert_not_called()
            jobs.core_desktop_serve(io.BytesIO(self.frame(entry)), io.BytesIO(), None, state, grant)
            self.assertEqual(outcomes, ["matched", "rejected"])
            self.assertEqual(bound.call_count, 3)

    def test_windows_binary_envelope_has_one_exact_frame(self):
        state = str(uuid4())
        request = {"action": "large-files", "operation": "info", "expected_core_state_id": state}
        frame = jobs.transfer_wire.pack(request)
        def receive(inner):
            wire = jobs.transfer_wire.transport_packet(inner, "windows", core_bound=True)
            out = io.BytesIO()
            jobs.core_rpc_serve(io.BytesIO(wire), out, jobs.node_ssh.CORE_TRANSFER_COMMAND,
                               state_id=state, wrapped_transfer=True)
            return jobs.transfer_wire.read(io.BytesIO(out.getvalue()))[0]
        with patch.object(jobs.large_files, "dispatch", return_value=({"verified": True}, b"")) as dispatch:
            self.assertIn("trailing", receive(frame + b"bad")["error"])
            dispatch.assert_not_called()
            self.assertEqual(receive(frame), {"result": {"verified": True}})

    def test_owner_actions_and_non_api_commands_never_dispatch(self):
        with patch.object(jobs, 'dispatch', side_effect=AssertionError('No dispatch')):
            for action in ('init', 'worker', 'mode', 'approve', 'register', 'shutdown',
                           'process-access', 'resource-policy', 'files-grant', 'capability-register'):
                with self.subTest(action=action):
                    self.assertIn('error', self.serve(self.frame({'action': action})))
            for command in (None, '', 'python3 -', 'internal-sftp',
                            jobs.CORE_RPC_COMMAND + '; /bin/sh', jobs.CORE_RPC_COMMAND + ' '):
                with self.subTest(command=command):
                    self.assertIn('error', self.serve(b'', command))

    def test_key_withdrawal_is_bound_to_the_authenticated_controller_and_state(self):
        state, node, caller, binding = (str(uuid4()) for _ in range(4))
        request = {"controller_id": caller, "node_id": node, "state_id": state}
        command = jobs.node_ssh.CORE_WITHDRAW_COMMAND
        runtime = {"state_id": state, "node_id": node}
        with patch.object(jobs, "_bound_controller", return_value=caller), \
                patch.object(jobs, "_core_node_info", return_value=runtime), \
                patch.object(jobs.node_ssh, "withdraw_managed_key") as withdraw, \
                patch.object(jobs, "dispatch", side_effect=AssertionError("Withdrawal must not invoke the job API")):
            for wrong in ("controller_id", "state_id", "node_id"):
                with self.subTest(wrong=wrong):
                    frame = self.frame({**request, wrong: str(uuid4())})
                    self.assertIn("error", self.serve(frame, command, state_id=state, key_binding=binding))
            self.assertIn("error", self.serve(self.frame(request), command, state_id=state))
            self.assertIn("error", self.serve(self.frame(request), command, state_id=str(uuid4()), key_binding=binding))
            withdraw.assert_not_called()
            answer = self.serve(self.frame(request), command, state_id=state, key_binding=binding)
            self.assertEqual(answer, {"result": {**request, "withdrawn": True}})
            withdraw.assert_called_once_with(jobs.ROOT, caller, binding)

    def test_malformed_ambiguous_and_oversize_frames_never_dispatch(self):
        maximum = jobs.direct_execution.MAX_TRANSPORT_BYTES
        invalid = [b'[]', b'null', b'{"action":true}', b'{"action":"resources","action":"process"}',
                   b'{"action":"process","env":{"x":1,"x":2}}',
                   b'{"action":"process","x":NaN}', b'{"action":"process","x":Infinity}',
                   b'{"action":"process","x":1e9999}', b'\xff', b'{']
        with patch.object(jobs, 'dispatch', side_effect=AssertionError('No dispatch')):
            for raw in invalid:
                with self.subTest(raw=raw):
                    self.assertIn('error', self.serve(jobs.wire_framing.pack(raw, maximum)))
            for raw in (b'', b'notframe\n', b'00000004\n{}', f'{maximum + 1:08x}\n'.encode()):
                with self.subTest(raw=raw):
                    self.assertIn('error', self.serve(raw))

    def test_exactly_one_request_never_waits_for_eof_or_dispatches_second_frame(self):
        first = self.frame({'action': 'resources'})

        class NoEOF(io.BytesIO):
            def read(self, size=-1):
                if size < 0 or self.tell() == len(first):
                    raise AssertionError('Do not wait for EOF')
                return super().read(size)

        with patch.object(jobs, 'dispatch', return_value={'mode': 'ask'}) as dispatch:
            output = io.BytesIO()
            jobs.core_rpc_serve(NoEOF(first), output, jobs.CORE_RPC_COMMAND)
            self.assertEqual({'result': {'mode': 'ask'}}, json.loads(output.getvalue()))
            dispatch.assert_called_once_with(action='resources')
        with patch.object(jobs, 'dispatch', return_value={}) as dispatch:
            self.assertEqual({'result': {}}, self.serve(first + self.frame({'action': 'stop'})))
            dispatch.assert_called_once_with(action='resources')

    def test_utf8_response_bound_and_unknown_outcome_message(self):
        packet = self.frame({'action': 'resources'})
        with patch.object(jobs, 'dispatch', return_value={'text': 'é🙂'}):
            self.assertEqual({'result': {'text': 'é🙂'}}, self.serve(packet))
        for result in ({'text': 'x' * jobs.direct_execution.MAX_RESPONSE_BYTES},
                       {'x': float('nan')}, {'text': '\ud800'}):
            with self.subTest(result_type=type(result['text' if 'text' in result else 'x']).__name__), \
                    patch.object(jobs, 'dispatch', return_value=result):
                self.assertIn('original request ID', self.serve(packet)['error'])

    def test_every_existing_json_action_reaches_the_same_dispatcher(self):
        for action in jobs.CORE_RPC_ACTIONS - {'node-info', 'desktop-inspect', jobs.PAIRING_OFFER_ACTION}:
            with self.subTest(action=action), patch.object(jobs, 'dispatch', return_value={}) as dispatch:
                self.serve(self.frame({'action': action}))
                dispatch.assert_called_once_with(action=action)

    def test_delegated_offer_requires_current_bound_key_and_owner_configuration(self):
        state, node, key, initiator = (str(uuid4()) for _ in range(4))
        request = {"action": jobs.PAIRING_OFFER_ACTION, "expected_core_state_id": state, "node_id": node}
        with TemporaryDirectory() as directory:
            root = jobs.transfer_storage._directory(Path(directory).resolve() / "jobs", create=True, private=True)
            catalog = root / "nodes.json"
            with jobs.transfer_storage._open(root / jobs.PAIRING_PROVIDER, create=True, write=True, private=True) as stream:
                stream.write(json.dumps({"version": 1, "initiators": [str(uuid4())], "catalog": str(catalog)}).encode())
            with patch.object(jobs, "ROOT", root), patch.object(jobs, "_bound_controller", return_value=initiator), \
                    patch.object(jobs, "_core_node_info", return_value={"state_id": state, "node_id": node}), \
                    patch.object(jobs.subprocess, "Popen") as launch, patch.object(jobs, "dispatch") as dispatch:
                self.assertIn("bound", self.serve(self.frame(request), catalog=catalog, state_id=state)["error"])
                self.assertIn("different", self.serve(self.frame({**request, "node_id": str(uuid4())}),
                                                      catalog=catalog, state_id=state, key_binding=key)["error"])
                self.assertIn("has not enabled", self.serve(self.frame(request), catalog=catalog, state_id=state,
                                                            key_binding=key)["error"])
                launch.assert_not_called()
                dispatch.assert_not_called()

    def test_response_limit_includes_its_terminating_newline(self):
        empty_size = len(json.dumps({'result': {'text': ''}}, ensure_ascii=False).encode())
        limit = jobs.direct_execution.MAX_RESPONSE_BYTES
        for size in (limit - 1, limit):
            with self.subTest(encoded_json_bytes=size), patch.object(jobs, 'dispatch',
                    return_value={'text': 'x' * (size - empty_size)}):
                output = io.BytesIO()
                jobs.core_rpc_serve(io.BytesIO(self.frame({'action': 'resources'})), output, jobs.CORE_RPC_COMMAND)
                raw = output.getvalue()
                self.assertLessEqual(len(raw), limit)
                answer = json.loads(raw)
                if size == limit - 1:
                    self.assertIn('result', answer)
                    self.assertEqual(limit, len(raw))
                else:
                    self.assertIn('original request ID', answer['error'])

    def test_node_info_accepts_only_the_destination_catalog_binding(self):
        with patch.object(jobs, '_core_node_info', side_effect=AssertionError('No node read')):
            for fields in ({'catalog': '/other/catalog.json'}, {'node_id': str(uuid4())}, {'mode': 'full'}):
                with self.subTest(fields=fields):
                    self.assertIn('error', self.serve(self.frame({'action': 'node-info', **fields})))
            self.assertIn('error', self.serve(self.frame({'action': 'node-info'}), 'python3 -'))
        self.assertIn('error', self.serve(self.frame({'action': 'node-info'})))


class CoreRuntimeTests(unittest.TestCase):
    def test_binary_dispatch_checks_the_database_identity_inside_its_transaction(self):
        with TemporaryDirectory(prefix="vincula-core-binary-") as directory:
            root = Path(directory).resolve() / "jobs"
            with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
                jobs.initialize()
                with jobs.transaction(read_only=True) as db:
                    original = jobs.resource_policy.state_id(db)
                for pin, expected_key in ((str(uuid4()), "error"), (original, "result")):
                    packet = jobs.transfer_wire.pack({"action": "large-files", "operation": "info",
                                                      "expected_core_state_id": pin})
                    out = io.BytesIO()
                    jobs.core_rpc_serve(io.BytesIO(packet), out, jobs.node_ssh.CORE_TRANSFER_COMMAND, state_id=pin)
                    reply, body = jobs.transfer_wire.read(io.BytesIO(out.getvalue()))
                    self.assertEqual(set(reply), {expected_key})
                    self.assertEqual(body, b"")

    def test_desktop_guard_reads_the_committed_state_during_a_worker_write(self):
        with TemporaryDirectory(prefix="vincula-core-desktop-state-") as directory:
            root = Path(directory).resolve() / "jobs"
            with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
                jobs.initialize()
                with jobs.transaction(read_only=True) as db:
                    state_id = jobs.resource_policy.state_id(db)
                with jobs.transaction() as writer:
                    writer.execute("UPDATE resource_identity SET state_id = ? WHERE id = 1", (str(uuid4()),))
                    jobs._desktop_state_matches(state_id)
                with self.assertRaisesRegex(ValueError, "state changed"):
                    jobs._desktop_state_matches(state_id)

    def test_resource_status_survives_disk_error_during_a_worker_write(self):
        with TemporaryDirectory(prefix="vincula-core-resource-read-") as directory:
            root = Path(directory).resolve() / "jobs"
            with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
                jobs.initialize()
                before = jobs.dispatch("resources")
                with jobs.transaction() as writer, patch.object(jobs.shutil, "disk_usage", side_effect=OSError):
                    writer.execute("UPDATE resource_identity SET state_id = ? WHERE id = 1", (str(uuid4()),))
                    during = jobs.dispatch("resources")
                self.assertEqual(during["state_id"], before["state_id"])
                self.assertEqual(during["policy_revision"], before["policy_revision"])
                self.assertNotIn("core_storage", during)

    def test_native_reads_use_the_committed_snapshot_during_a_worker_write(self):
        with TemporaryDirectory(prefix="vincula-process-reader-") as directory:
            root = Path(directory).resolve() / "jobs"
            with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
                jobs.initialize()
                with jobs.transaction() as writer:
                    jobs.direct_execution.set_enabled(writer, True)
                    writer.execute("INSERT INTO worker_environment (id,path,pathext) VALUES (1,?,?)",
                                   (str(Path(sys.executable).parent), ".EXE;.COM;.BAT;.CMD"))
                key = str(uuid4())
                original = jobs.dispatch_process("execute", 1, key, argv=[sys.executable, "-V"], cwd=str(root))
                with jobs.transaction() as writer:
                    jobs.direct_execution.set_enabled(writer, False)
                    self.assertTrue(jobs.dispatch_process("info", 1)["enabled"])
                    self.assertEqual(jobs.dispatch_process("read", 1, key), original)
                self.assertFalse(jobs.dispatch_process("info", 1)["enabled"])

    def test_cli_returns_without_eof_and_never_initializes_a_missing_runtime(self):
        with TemporaryDirectory(prefix='vincula-core-missing-') as name, TemporaryFile() as output:
            home = Path(name).resolve()
            environment = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
                LOCALAPPDATA=str(home / 'AppData'), SSH_ORIGINAL_COMMAND=jobs.CORE_RPC_COMMAND)
            process = subprocess.Popen([sys.executable, '-I', '-B', str(Path(jobs.__file__).resolve()),
                'core-stdin'], env=environment, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.PIPE)
            try:
                process.stdin.write(self.frame({'action': 'resources'}))
                process.stdin.flush()  # Keep the connection open: the frame determines completion.
                self.assertEqual(0, process.wait(timeout=30))
                process.stdin.close()
                process.stdin = None
                _, errors = process.communicate(timeout=5)
                self.assertEqual(b'', errors)
                output.seek(0)
                self.assertIn('error', json.loads(output.read()))
                self.assertEqual([], list(home.iterdir()), 'An RPC must not initialize a missing node')
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)

    def test_desktop_inspection_starts_only_the_private_fixed_helper_and_returns_no_paths(self):
        with TemporaryDirectory(prefix="vincula-core-desktop-") as directory:
            base = Path(directory).resolve()
            name = "Vincula-Desktop" if jobs.WINDOWS else "vincula-desktop"
            desktop = base / name
            info = {"node_id": str(uuid4()), "state_id": str(uuid4()),
                    "os_family": "windows" if jobs.WINDOWS else "linux"}
            with patch.object(jobs, "ROOT", base / "jobs"):
                self.assertEqual(jobs._core_desktop_inspect(info)["desktop"], {"state": "not_installed"})
                self.assertFalse(desktop.exists())
                jobs.transfer_storage._directory(desktop / "control", private=True, create=True)
                payload = (
                    "import json,sys\n"
                    f"assert json.load(sys.stdin)=={{'action':'inspect','node_id':{info['node_id']!r}}}\n"
                    f"print(json.dumps({{'ok':True,'result':{{'node_id':{info['node_id']!r},"
                    f"'family':{info['os_family']!r},'local_path':'private fixture'}}}}))\n"
                ).encode("ascii")
                for path, data in ((desktop / "deployment.json", b'{"enabled":true}'), (desktop / "desktop_node.py", payload)):
                    with jobs.transfer_storage._open(path, create=True, write=True, private=True) as stream:
                        stream.write(data)
                self.assertEqual(jobs._core_desktop_inspect(info), {**info, "desktop": {"state": "verified"}})
                self.assertEqual(jobs._core_desktop_inspect({**info, "node_id": str(uuid4())})["desktop"],
                                 {"state": "unavailable"})

    def test_real_workers_preserve_ask_full_exit_and_original_request(self):
        with TemporaryDirectory(prefix='vincula-core-json-') as name:
            base = Path(name).resolve()
            for mode in ('ask', 'full'):
                with self.subTest(mode=mode):
                    self.run_owner(base / mode, mode)

    def run_owner(self, home, mode):
        # Windows mode0700 can grant a logon SID instead of the account SID.
        # Use the same explicit account-private storage as the owner installer.
        jobs.transfer_storage._directory(home, private=True, create=True)
        environment = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
                           LOCALAPPDATA=str(home / 'AppData'), SSH_ORIGINAL_COMMAND=jobs.CORE_RPC_COMMAND)
        root = home / ('AppData/Vincula-Jobs' if jobs.WINDOWS else '.local/share/vincula-jobs')
        catalog = home / 'catalog/nodes.json'
        # Build the worker fixture directly. The installer intentionally
        # refuses fresh setup on a host with an existing system service.
        jobs.transfer_storage._directory(root, private=True, create=True)
        jobs.transfer_storage._directory(catalog.parent, private=True, create=True)
        state, node = str(uuid4()), str(uuid4())
        family = 'windows' if jobs.WINDOWS else 'linux'
        database = root / 'jobs.sqlite3'
        with jobs.transfer_storage._open(database, private=True, create=True, write=True):
            pass
        jobs.initialize_schema(database, state_id=state)
        with closing(sqlite3.connect(database)) as db, db:
            jobs.set_mode(db, mode)
            jobs.direct_execution.set_enabled(db, True)
        with jobs.transfer_storage._open(catalog, private=True, create=True, write=True) as stream:
            stream.write(json.dumps({'local': node, 'nodes': [{'id': node, 'family': family,
                                                               'label': 'Core ingress fixture'}]}).encode())
        jobs.publish_helpers(root)
        helper = root / 'jobs.py'

        def cli(*args):
            return subprocess.run([sys.executable, '-I', '-B', str(helper), *args],
                env=environment, capture_output=True, check=True, timeout=30)

        def rpc(request, *options):
            data = self.frame(request)
            answer = subprocess.run([sys.executable, '-I', '-B', str(helper), 'core-stdin', *options],
                env=environment, input=data, capture_output=True, check=True, timeout=15)
            self.assertEqual(b'', answer.stderr)
            return json.loads(answer.stdout)

        def policy():
            with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
                return db.execute('SELECT mode FROM policy').fetchone()[0]

        node_info = {'action': 'node-info'}
        options = ('--catalog', str(catalog))
        expected_info = {'protocol_version': 1, 'node_id': node, 'state_id': state,
                         'os_family': family, 'mode': mode,
                         'native_execution_enabled': True, 'worker': None}
        self.assertEqual({'result': expected_info}, rpc(node_info, *options))
        self.assertIn('error', rpc(node_info, '--catalog', 'relative.json'))
        self.assertIn('error', rpc(node_info, '--catalog', str(home / 'missing.json')))
        wrong_binding = ('--state-id', str(uuid4()))
        self.assertIn('Core state changed', rpc(node_info, *options, *wrong_binding)['error'])
        self.assertIn('Core state changed', rpc({'action': 'resources'}, *wrong_binding)['error'])

        worker = subprocess.Popen([sys.executable, '-I', '-B', str(helper), 'worker'],
            env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 15
            while True:
                self.assertIsNone(worker.poll(), 'Private worker exited before readiness')
                info = rpc({'action': 'resources'})['result']
                if info['worker'] and info['worker']['fresh'] and info['worker']['observation_fresh']:
                    break
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.05)
            observation = {field: info['worker'][field] for field in ('generation', 'protocol_version', 'fresh')}
            self.assertEqual({'result': dict(expected_info, worker=observation)}, rpc(node_info, *options))
            marker = 'CORE_JSON_' + uuid4().hex
            request = {'action': 'process', 'operation': 'execute', 'protocol_version': 2,
                'job_id': str(uuid4()), 'argv': [sys.executable, '-c',
                    "print('" + marker + "');raise SystemExit(7)"],
                'cwd': None, 'env': None, 'stdin_text': None,
                'expected_state_id': state, 'timeout_seconds': 30,
                'resources': {'cpu_millis': 1000, 'memory_bytes': 33554432, 'gpus': []}}
            for invalid in (dict(request, operation='approve'), dict(request, approval_mode='full'),
                            dict(request, action='mode'), dict(request, python_source='print(1)')):
                self.assertIn('error', rpc(invalid))
            refused = rpc(dict(request, expected_core_state_id=str(uuid4())))
            self.assertIn('Core state changed', refused['error'])
            with closing(sqlite3.connect((root / 'jobs.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
                self.assertIsNone(db.execute('SELECT id FROM jobs WHERE id=?', (request['job_id'],)).fetchone())
            answer = rpc(dict(request, expected_core_state_id=state))
            self.assertIn('result', answer, answer)
            answer = answer['result']
            read = {'action': 'process', 'operation': 'read', 'protocol_version': 2,
                    'job_id': request['job_id'], 'expected_state_id': state}
            if mode == 'ask':
                self.assertEqual('pending', answer['state'])
                time.sleep(.2)
                self.assertEqual('pending', rpc(read)['result']['state'])
                self.assertEqual('', rpc(read)['result']['stdout']['text'])
                cli('approve', request['job_id'], '--sha256', answer['manifest']['sha256'])
            deadline = time.monotonic() + 20
            while True:
                value = rpc(read)['result']
                if value['state'] == 'completed':
                    break
                self.assertLess(time.monotonic(), deadline, value)
                time.sleep(.05)
            self.assertEqual(7, value['exit_code'])
            self.assertIn(marker, value['stdout']['text'])
            self.assertEqual(value, rpc(read)['result'])
            self.assertEqual(value, rpc(request)['result'], 'Same UUID must return the original result')
            self.assertIn('error', rpc(dict(request, argv=[sys.executable, '-c', 'raise SystemExit(0)'])))
            self.assertEqual(value, rpc(read)['result'])
            self.assertEqual(mode, policy())
            cli('shutdown')
            self.assertEqual(0, worker.wait(timeout=15))
            self.assertEqual({'result': dict(expected_info, worker=dict(observation, fresh=False))},
                             rpc(node_info, *options))
        finally:
            if worker.poll() is None:
                # Only this test's original child; no service or external PID.
                cli('shutdown')
            try:
                worker.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.communicate(timeout=5)

    @staticmethod
    def frame(request):
        return jobs.wire_framing.pack(json.dumps(request).encode(), jobs.direct_execution.MAX_TRANSPORT_BYTES)


if __name__ == '__main__':
    unittest.main()
