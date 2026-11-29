# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Private fabricated SQLite snapshots and fake public CLI; no Discovery runtime."""

from copy import deepcopy
from contextlib import closing
import json
import io
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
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
        for content, code in ((b'public-json', 0), (b'x' * (bridge.MAX_OUTPUT + 1), 0),
                              (b'error', 1)):
            with self.subTest(code=code, size=len(content)):
                process = Mock(stdout=io.BytesIO(content), returncode=code)
                with patch.object(bridge.subprocess, 'Popen', return_value=process) as spawn:
                    if code or len(content) > bridge.MAX_OUTPUT:
                        error = subprocess.CalledProcessError if code else ValueError
                        with self.assertRaises(error):
                            bridge._run_cli(['trusted-cli', 'peers'], timeout=.1)
                    else:
                        self.assertEqual(bridge._run_cli(['trusted-cli', 'peers'], timeout=.1), content)
                spawn.assert_called_once_with(['trusted-cli', 'peers'], stdin=subprocess.DEVNULL,
                                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                process.kill.assert_not_called()
        process = Mock(stdout=io.BytesIO(b''), returncode=-9)
        process.wait.side_effect = [subprocess.TimeoutExpired('fake', .1), -9]
        with patch.object(bridge.subprocess, 'Popen', return_value=process):
            with self.assertRaises(subprocess.TimeoutExpired):
                bridge._run_cli(['trusted-cli'], timeout=.1)
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_count, 2)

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
