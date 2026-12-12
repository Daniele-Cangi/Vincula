# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private fabricated SQLite snapshots and fake public CLI; no Discovery runtime."""

from copy import deepcopy
from contextlib import closing
import base64
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

import discovery_bridge as bridge
import node_registry


class DiscoveryBridgeTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.state = self.root / 'discovery'
        self.state.mkdir()
        self.peer_id, self.core_id, self.local_id = (str(uuid4()) for _ in range(3))
        self.alias = 'discovery-' + UUID(self.peer_id).hex
        self.registry = node_registry.Registry(self.local_id, (
            node_registry.Node(self.local_id, 'Local', 'linux'),
            node_registry.Node(self.core_id, 'Existing', 'windows', (self.alias,)),
        ))
        self.peer = dict(node_id=self.peer_id, state='associated', policy='presence_only',
                         presence='available', last_seen=1700000000, address='192.0.2.33')
        self.document = dict(schema_version=1, peers=[self.peer])
        self.installation = bridge.Installation(Path(sys.executable))

    def create_database(self):
        path = self.state / 'peers.sqlite3'
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('CREATE TABLE original (value TEXT)')
            db.execute("INSERT INTO original VALUES ('unchanged')")
        return path

    def inspect(self, runner, **kwargs):
        return bridge.inspect_discovery(self.registry, source=self.state,
                                        installation=self.installation, runner=runner, **kwargs)

    def assert_unobserved(self, result):
        self.assertEqual(result['core_authorization'], 'unobserved')
        self.assertEqual(result['core_policy'], 'unchanged')
        self.assertFalse(result['observed_address_is_ssh_endpoint'])

    def test_valid_public_schema_links_existing_alias_without_mutation(self):
        before = deepcopy(self.registry.__dict__)
        source = deepcopy(self.document)
        source['future'] = {'ignored': True}
        source['peers'][0]['new_field'] = 'not a command'
        result = bridge.parse_peers(json.dumps(source).encode(), self.registry)
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['origin_node_id'], self.local_id)
        self.assertEqual(result['bridge_schema_version'], 1)
        self.assertEqual(result['discovery_schema_version'], 1)
        self.assertEqual(result['peers'][0]['link_state'], 'linked')
        self.assertEqual(result['peers'][0]['core_node_id'], self.core_id)
        self.assertEqual(result['peers'][0]['policy'], 'presence_only')
        self.assertEqual(result['peers'][0]['known_values'],
                         dict(state=True, policy=True, presence=True))
        self.assertNotIn('new_field', result['peers'][0])
        self.assertEqual(self.registry.__dict__, before)
        self.assert_unobserved(result)

    def test_unlinked_and_nonassociated_peers_do_not_gain_core_links(self):
        for changes, expected in ((dict(node_id=str(uuid4())), 'associated_unlinked'),
                                  (dict(state='pending', policy=None), 'not_associated'),
                                  (dict(state='revoked'), 'not_associated')):
            with self.subTest(changes=changes):
                document = dict(schema_version=1, peers=[self.peer | changes])
                result = bridge.parse_peers(document, self.registry)
                self.assertEqual(result['peers'][0]['link_state'], expected)
                self.assertIsNone(result['peers'][0]['core_node_id'])
                self.assertEqual(result['peers'][0]['existing_core_node_ids'],
                                 [] if 'node_id' in changes else [self.core_id])
                self.assert_unobserved(result)

    def test_conflicting_core_aliases_are_ambiguous(self):
        registry = SimpleNamespace(local_id=self.local_id, nodes=(
            node_registry.Node(self.core_id, 'One', 'linux', (self.alias,)),
            node_registry.Node(str(uuid4()), 'Two', 'linux', (self.alias,))))
        result = bridge.parse_peers(self.document, registry)
        self.assertEqual(result['peers'][0]['link_state'], 'ambiguous')
        self.assertIsNone(result['peers'][0]['core_node_id'])

    def test_invalid_conflicting_or_unsupported_documents_fail_closed(self):
        invalid = [b'{', {}, {'schema_version': True, 'peers': []},
                   dict(schema_version=1, peers=[self.peer, self.peer | dict(state='revoked')]),
                   dict(schema_version=1, peers='not-list')]
        for changes in (dict(node_id='ubuntu'), dict(last_seen=True), dict(last_seen=-1),
                        dict(address=['ssh']), dict(state=7), dict(state={}), dict(state=True),
                        dict(state=''), dict(state='x' * 129), dict(policy=5),
                        dict(presence=[]), dict(presence='fresh\x00'), dict(policy='x\x7f')):
            invalid.append(dict(schema_version=1, peers=[self.peer | changes]))
        for value in invalid:
            with self.subTest(value=value):
                result = bridge.parse_peers(value, self.registry)
                self.assertEqual(result['status'], 'invalid')
                self.assertEqual(result['peers'], [])
        result = bridge.parse_peers(dict(schema_version=2, peers=[self.peer]), self.registry)
        self.assertEqual(result['status'], 'unsupported')
        self.assertEqual(result['discovery_schema_version'], 2)
        self.assertEqual(result['peers'], [])

    def test_future_metadata_is_preserved_without_reinterpreting_core_access(self):
        future = self.peer | dict(state='awaiting_rotation', policy='capability_policy_v2',
                                  presence='degraded', future_field={'ignored': True})
        result = bridge.parse_peers(dict(schema_version=1, peers=[future]), self.registry)
        self.assertEqual(result['status'], 'available')
        peer = result['peers'][0]
        for name in ('state', 'policy', 'presence'):
            self.assertEqual(peer[name], future[name])
        self.assertEqual(peer['known_values'], dict(state=False, policy=False, presence=False))
        self.assertEqual(peer['link_state'], 'not_associated')
        self.assertEqual(peer['existing_core_node_ids'], [self.core_id])
        self.assertIsNone(peer['core_node_id'])
        self.assertNotIn('future_field', peer)
        self.assert_unobserved(result)
        future['state'] = 'associated'
        result = bridge.parse_peers(dict(schema_version=1, peers=[future]), self.registry)
        self.assertEqual(result['peers'][0]['link_state'], 'linked')
        self.assertEqual(result['peers'][0]['known_values'],
                         dict(state=True, policy=False, presence=False))
        self.assert_unobserved(result)

    def test_output_and_record_counts_are_bounded(self):
        for value in (b' ' * (bridge.MAX_OUTPUT + 1),
                      dict(schema_version=1, peers=[self.peer] * (bridge.MAX_PEERS + 1))):
            self.assertEqual(bridge.parse_peers(value, self.registry)['status'], 'invalid')

    def test_cli_initializes_only_private_consistent_backup(self):
        original = self.create_database()
        before = original.read_bytes()
        calls, snapshot_paths = [], []
        def runner(argv, *, timeout):
            calls.append(argv)
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 3)
            if argv[-1] == '--version':
                return b'vincula-discovery 0.11.0\n'
            self.assertEqual(argv[:5], [sys.executable, '-I', '-B', '-m', 'vincula_discovery'])
            self.assertEqual(argv[-3:-1], ['peers', '--state-dir'])
            snapshot = Path(argv[-1])
            snapshot_paths.append(snapshot)
            self.assertNotEqual(snapshot, self.state)
            if os.name != 'nt':
                self.assertEqual(snapshot.stat().st_mode & 0o777, 0o700)
            self.assertEqual({path.name for path in snapshot.iterdir()}, {'peers.sqlite3'})
            with closing(sqlite3.connect(snapshot / 'peers.sqlite3')) as db, db:
                self.assertEqual(db.execute('SELECT value FROM original').fetchone()[0], 'unchanged')
                db.execute('CREATE TABLE cli_initialized (value TEXT)')
                db.execute("UPDATE original SET value='snapshot only'")
            return json.dumps(self.document).encode()
        result = self.inspect(runner)
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['discovery_package_version'], '0.11.0')
        self.assertEqual(len(calls), 2)
        self.assertEqual(original.read_bytes(), before)
        with closing(sqlite3.connect(original)) as db:
            self.assertEqual(db.execute('SELECT value FROM original').fetchone()[0], 'unchanged')
            self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(), [('original',)])
        self.assertFalse(snapshot_paths[0].exists())

    def test_readonly_backup_includes_uncheckpointed_wal_rows(self):
        original = self.create_database()
        with closing(sqlite3.connect(original)) as live:
            live.execute('PRAGMA journal_mode=WAL')
            live.execute("INSERT INTO original VALUES ('wal committed')")
            live.commit()
            def runner(argv, *, timeout):
                if argv[-1] == '--version':
                    raise OSError('optional metadata unavailable')
                with closing(sqlite3.connect(Path(argv[-1]) / 'peers.sqlite3')) as snapshot:
                    values = snapshot.execute('SELECT value FROM original ORDER BY rowid').fetchall()
                self.assertEqual(values, [('unchanged',), ('wal committed',)])
                return json.dumps(self.document).encode()
            result = self.inspect(runner)
            self.assertEqual(result['status'], 'available')
            self.assertIsNone(result['discovery_package_version'])
            self.assertEqual(live.execute('SELECT COUNT(*) FROM original').fetchone()[0], 2)

    def test_backup_uses_readonly_uri_for_literal_escaped_path(self):
        original = self.create_database().rename(self.state / 'peers # % é.sqlite3')
        before = original.read_bytes()
        target = self.root / 'snapshot.sqlite3'
        connect = sqlite3.connect
        source_uri = original.as_uri() + '?mode=ro'
        opened = []

        def verify_connection(database, *args, **kwargs):
            connection = connect(database, *args, **kwargs)
            if database == source_uri:
                try:
                    # Check the open mode before query_only can hide a writable
                    # connection. URI interpretation must not depend on the
                    # platform SQLite build's default configuration.
                    self.assertIs(kwargs.get('uri'), True)
                    with self.assertRaises(sqlite3.OperationalError):
                        connection.execute('CREATE TABLE forbidden (value TEXT)')
                    opened.append(database)
                except BaseException:
                    connection.close()
                    raise
            return connection

        with patch.object(bridge.sqlite3, 'connect', side_effect=verify_connection):
            bridge._backup(original, target, time.monotonic() + 3)
        self.assertEqual(opened, [source_uri])
        self.assertEqual(original.read_bytes(), before)
        with closing(connect(target)) as snapshot:
            self.assertEqual(snapshot.execute('SELECT value FROM original').fetchall(), [('unchanged',)])

    def test_absence_or_failure_is_isolated_and_missing_state_is_not_created(self):
        missing = self.root / 'never-created'
        with patch.object(bridge, '_snapshot_directory') as snapshot, \
                patch.object(bridge, '_run_cli') as runner:
            result = bridge.inspect_discovery(self.registry, source=missing)
            self.assertEqual(result['status'], 'unavailable')
            self.assertFalse(missing.exists())
            snapshot.assert_not_called()
            runner.assert_not_called()
        self.create_database()
        for error in (OSError('unavailable'), subprocess.TimeoutExpired('fake', 1),
                      RuntimeError('optional dependency failure')):
            with self.subTest(error=error):
                def fail(argv, *, timeout):
                    raise error
                self.assertEqual(self.inspect(fail)['status'], 'unavailable')

    def test_default_locations_and_missing_runtime_do_not_create_it(self):
        self.create_database()
        with patch.object(bridge, '_run_cli') as runner, \
                patch.object(bridge.shutil, 'which', return_value=None):
            result = bridge.inspect_discovery(self.registry, source=self.state)
            self.assertEqual(result['status'], 'unavailable')
            self.assertFalse((self.state / 'runtime').exists())
            runner.assert_not_called()
        with patch.object(bridge.sys, 'platform', 'linux'), \
                patch.dict(bridge.os.environ, {'XDG_STATE_HOME': str(self.root)}):
            self.assertEqual(bridge._state_directory(), self.root / 'vincula-discovery')
        with patch.object(bridge.sys, 'platform', 'win32'), \
                patch.dict(bridge.os.environ, {'LOCALAPPDATA': str(self.root)}):
            self.assertEqual(bridge._state_directory(), self.root / 'VinculaDiscovery')
        for platform, folder, executable in (('linux', 'bin', 'python'),
                                              ('win32', 'Scripts', 'python.exe')):
            runtime = self.state / 'runtime' / folder
            runtime.mkdir(parents=True, exist_ok=True)
            python = runtime / executable
            python.write_bytes(b'not executed')
            with patch.object(bridge.sys, 'platform', platform):
                self.assertEqual(bridge._installation(self.state), bridge.Installation(python))

    def test_path_console_fallback_with_existing_state(self):
        self.create_database()
        console = self.root / 'vincula-discovery'
        console.write_bytes(b'not executed')
        calls = []
        def runner(argv, *, timeout):
            calls.append(argv)
            self.assertEqual(argv[0], str(console))
            self.assertNotIn('-m', argv)
            return (b'vincula-discovery 0.12.0\n' if argv[-1] == '--version'
                    else json.dumps(self.document).encode())
        with patch.object(bridge.shutil, 'which', return_value=str(console)) as which:
            result = bridge.inspect_discovery(self.registry, source=self.state, runner=runner)
        which.assert_called_once_with('vincula-discovery')
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['discovery_package_version'], '0.12.0')
        self.assertEqual(len(calls), 2)

    def test_bad_source_and_timeout_never_execute_cli(self):
        path = self.create_database()
        path.write_bytes(b'not a sqlite database')
        with patch.object(bridge, '_run_cli') as runner:
            self.assertEqual(self.inspect(runner)['status'], 'unavailable')
            for timeout in (0, -1, float('inf'), float('nan'), True, 11):
                with self.subTest(timeout=timeout):
                    self.assertEqual(self.inspect(runner, timeout=timeout)['status'], 'invalid')
            runner.assert_not_called()

    def test_cli_capture_is_bounded_and_timeout_kills_original(self):
        cases = [('print("public-json",end="")', None),
                 ('import sys;sys.stdout.write("x"*' + str(bridge.MAX_OUTPUT + 1) + ')', ValueError),
                 ('raise SystemExit(7)', subprocess.CalledProcessError),
                 ('import time;time.sleep(60)', subprocess.TimeoutExpired)]
        for script, error in cases:
            with self.subTest(error=error):
                command = [sys.executable, '-I', '-B', '-c', script]
                if error is not None:
                    with self.assertRaises(error):
                        bridge._run_cli(command, timeout=.15 if error is subprocess.TimeoutExpired else 3)
                else:
                    self.assertEqual(bridge._run_cli(command, timeout=3), b'public-json')

    def assert_process_gone(self, pid):
        if sys.platform == 'win32':
            import pywintypes
            import win32api
            import win32con
            import win32event
            try:
                handle = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
            except pywintypes.error as error:
                self.assertEqual(error.winerror, 87)
            else:
                try:
                    self.assertEqual(win32event.WaitForSingleObject(handle, 0), win32event.WAIT_OBJECT_0)
                finally:
                    handle.Close()
        else:
            self.assertFalse(Path(f'/proc/{pid}').exists(), 'Owned descendant was not reaped.')

    def descendant_case(self, detached):
        for repetition in range(2):
            marker = self.root / f'child-{detached}-{repetition}.json'
            child = ('import os,time;from pathlib import Path;'
                     f'Path({str(marker)!r}).write_text(str(os.getpid()));time.sleep(60)')
            provider = ('import subprocess,sys,time;from pathlib import Path;'
                        f'p=subprocess.Popen([sys.executable,"-I","-B","-c",{child!r}],'
                        f'start_new_session={detached!r});'
                        f'marker=Path({str(marker)!r});'
                        '\nwhile not marker.exists():time.sleep(.005)\n'
                        f'print({json.dumps(self.document)!r},flush=True)')
            output = bridge._run_cli([sys.executable, '-I', '-B', '-c', provider], timeout=3)
            self.assertEqual(json.loads(output), self.document)
            self.assert_process_gone(int(marker.read_text()))
            self.assertFalse(any(thread.name == 'local-cli-output' for thread in threading.enumerate()))

    def test_early_provider_exit_cleans_stdout_inheriting_descendant(self):
        self.descendant_case(detached=False)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux detached descendant ownership')
    def test_early_provider_exit_cleans_setsid_descendant(self):
        self.descendant_case(detached=True)

    def test_timed_out_batch_query_cleans_its_descendant_and_preserves_a_sibling(self):
        import local_process as local

        marker = self.root / "batch-child.pid"
        child = ("import os,time;from pathlib import Path;"
                 f"Path({str(marker)!r}).write_text(str(os.getpid()));time.sleep(60)")
        slow = ("import subprocess,sys,time;"
                f"subprocess.Popen([sys.executable,'-IB','-c',{child!r}]);"
                "time.sleep(60)")
        commands = [[sys.executable, "-IB", "-c", script]
                    for script in (slow, "print('successful link',end='')")]
        self.assertEqual(local.capture_many(commands, timeout=3, max_output=200),
                         [None, b"successful link"])
        self.assert_process_gone(int(marker.read_text()))

    def test_missing_cleanup_receipt_fences_only_future_metadata_captures(self):
        local = bridge.local_process
        with patch.object(local, '_uncertain', threading.Event()), \
                patch.object(local, '_uncertain_owner', None), \
                patch.object(local.subprocess, 'Popen', return_value=Mock(returncode=0)) as spawn:
            try:
                for _ in range(2):
                    with self.assertRaises(local.CleanupUnconfirmed):
                        bridge._run_cli(['fabricated-provider'], timeout=.1)
                spawn.assert_called_once()
                self.assertIsNotNone(local._uncertain_owner)
                self.assertFalse(local._uncertain_owner[1].closed)
            finally:
                if local._uncertain_owner is not None:
                    local._uncertain_owner[1].close()

    def test_late_cleaned_receipt_reconciles_original_without_reexecuting_it(self):
        local = bridge.local_process
        original = Mock(returncode=None)
        original.wait.side_effect = subprocess.TimeoutExpired('original guardian', .1)
        with patch.object(local, '_uncertain', threading.Event()), \
                patch.object(local, '_uncertain_owner', None):
            try:
                with patch.object(local.subprocess, 'Popen', return_value=original) as first:
                    with self.assertRaises(local.CleanupUnconfirmed):
                        bridge._run_cli(['old-command-must-not-run'], timeout=.1)
                    first.assert_called_once()
                owner, report, maximum = local._uncertain_owner
                self.assertIs(owner, original)
                self.assertEqual(maximum, bridge.MAX_OUTPUT)
                report.seek(0)
                report.write(json.dumps(dict(cleaned=True, code=7, timed_out=False, overflow=False,
                                            capture_error=None, error_diagnostic=None,
                                            output=base64.b64encode(b'old').decode())).encode())
                report.truncate()
                original.returncode = 0
                original.poll.return_value = 0
                real_popen = local.subprocess.Popen
                with patch.object(local.subprocess, 'Popen', wraps=real_popen) as next_launch:
                    value = bridge._run_cli([sys.executable, '-I', '-B', '-c', 'print("fresh",end="")'], timeout=3)
                    next_launch.assert_called_once()
                self.assertEqual(value, b'fresh')
                original.wait.assert_called_once()
                original.poll.assert_called_once()
                self.assertTrue(report.closed)
                self.assertFalse(local._uncertain.is_set())
                self.assertIsNone(local._uncertain_owner)
            finally:
                if local._uncertain_owner is not None:
                    local._uncertain_owner[1].close()

    def test_missing_executable_then_success_does_not_fence_metadata(self):
        local = bridge.local_process
        missing = str(self.root / 'removed-between-discovery-and-exec')
        expected = local.LocalCaptureError if sys.platform != 'win32' else subprocess.CalledProcessError
        with self.assertRaises(expected) as failure:
            bridge._run_cli([missing], timeout=3)
        if isinstance(failure.exception, local.LocalCaptureError):
            self.assertEqual(failure.exception.kind, 'launch_error')
            self.assertIsNone(failure.exception.exit_code)
            self.assertEqual(failure.exception.diagnostic['exception_type'], 'FileNotFoundError')
            self.assertEqual(failure.exception.diagnostic['errno'], 2)
            self.assertNotIn(missing, str(failure.exception))
            self.assertNotIn(missing, json.dumps(failure.exception.diagnostic))
        self.assertFalse(local._uncertain.is_set())
        self.assertEqual(bridge._run_cli([sys.executable, '-I', '-B', '-c', 'print("ready",end="")'], timeout=3),
                         b'ready')

    def test_reader_failure_with_confirmed_cleanup_has_typed_failure_receipt(self):
        local = bridge.local_process
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(side_effect=lambda *_: setattr(stream, 'closed', True))
        stream.read.side_effect = OSError('fabricated read failure')
        process = Mock(stdout=stream, returncode=0)
        specification = dict(argv=['not executed'], timeout=3, maximum=100)
        with patch.object(local.sys, 'platform', 'linux'), \
                patch.object(local, '_linux_prepare'), \
                patch.object(local, '_start_provider', return_value=process), \
                patch.object(local, '_observe', return_value=False), \
                patch.object(local, '_linux_cleanup') as cleaned, \
                patch.object(local.json, 'load', return_value=specification):
            receipt = local._guardian(os.getpid())
        cleaned.assert_called_once()
        self.assertTrue(receipt['cleaned'])
        self.assertEqual(receipt['code'], 0)
        self.assertEqual(receipt['capture_error'], 'capture_error')
        self.assertEqual(receipt['error_diagnostic']['phase'], 'output')
        self.assertEqual(receipt['error_diagnostic']['exception_type'], 'OSError')
        self.assertNotIn('fabricated read failure', json.dumps(receipt))
        self.assertTrue(stream.closed)

    def test_windows_job_uses_a_unique_nonempty_name_accepted_by_pywin32(self):
        names, groups = [], []
        def create(attributes, name):
            self.assertIsNone(attributes)
            self.assertIsInstance(name, str)
            self.assertTrue(name.startswith('Vincula-LocalCLI-'))
            self.assertEqual(len(UUID(name.removeprefix('Vincula-LocalCLI-')).hex), 32)
            names.append(name)
            group = Mock()
            groups.append(group)
            return group
        api = SimpleNamespace(CreateJobObject=Mock(side_effect=create),
                              QueryInformationJobObject=Mock(side_effect=lambda *_: {'BasicLimitInformation': {'LimitFlags': 0}}),
                              SetInformationJobObject=Mock(), JobObjectExtendedLimitInformation=9,
                              JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE=0x2000)
        with patch.dict(sys.modules, {'win32job': api}):
            self.assertIs(bridge.local_process._windows_job(), groups[0])
            self.assertIs(bridge.local_process._windows_job(), groups[1])
        self.assertNotEqual(names[0], names[1])
        self.assertEqual(api.SetInformationJobObject.call_count, 2)
        for group in groups:
            group.Close.assert_not_called()

    def test_typed_diagnostic_keeps_os_codes_without_exception_message_or_path(self):
        error = OSError(13, 'secret command arguments', '/private/operator/credential')
        error.winerror = 5
        value = bridge.local_process._error_diagnostic(error, 'launch')
        self.assertEqual(value, dict(phase='launch', exception_module='builtins',
                                     exception_type='PermissionError', errno=13, winerror=5))
        self.assertTrue(bridge.local_process._valid_diagnostic(value))
        self.assertNotIn('secret', json.dumps(value))
        self.assertNotIn('credential', json.dumps(value))

    def test_actual_python_stdout_json_survives_nonfatal_stderr_warning(self):
        script = ('import sys; '
                  'sys.stderr.write("nonfatal upstream advisory\\n"); '
                  'print(' + repr(json.dumps(self.document)) + ')')
        output = bridge._run_cli([sys.executable, '-I', '-B', '-c', script], timeout=3)
        result = bridge.parse_peers(output, self.registry)
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['peers'][0]['core_node_id'], self.core_id)
        self.assertNotIn(b'advisory', output)

    def test_source_links_and_oversized_databases_never_execute_cli(self):
        original = self.create_database()
        with original.open('r+b') as stream:
            stream.truncate(bridge.MAX_DATABASE + 1)
        with patch.object(bridge, '_run_cli') as runner:
            self.assertEqual(self.inspect(runner)['status'], 'invalid')
            runner.assert_not_called()
        original.unlink()
        target = self.root / 'separate.sqlite3'
        target.write_bytes(b'unchanged')
        try:
            original.symlink_to(target)
        except OSError:
            self.skipTest('This account cannot create symlinks.')
        with patch.object(bridge, '_run_cli') as runner:
            self.assertEqual(self.inspect(runner)['status'], 'invalid')
            self.assertEqual(target.read_bytes(), b'unchanged')
            runner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
