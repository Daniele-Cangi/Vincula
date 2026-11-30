# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Fresh local preparation and recovery, confined to private temporary roots."""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import jobs
import local_setup as setup
import node_access


class LostAcknowledgment(RuntimeError):
    pass


class LocalSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-fresh-local-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.home = self.base / 'owner'
        setup.STORE._directory(self.home, create=True, private=True)
        self.root = self.home / ('AppData/Vincula-Jobs' if jobs.WINDOWS else '.local/share/vincula-jobs')
        self.catalog = self.home / 'catalog/nodes.json'
        self.journal = self.root.parent / ('.' + self.root.name + '.local-setup')
        self.data = self.home / 'data'
        self.data.mkdir()

    def prepare(self, profile='full', **changes):
        values = dict(state_root=self.root, catalog=self.catalog)
        values.update(changes)
        return setup.setup(profile, **values)

    @contextmanager
    def database(self):
        with node_access._database(self.root / 'jobs.sqlite3', write=True) as db:
            yield db

    def private_files(self):
        return {str(path.relative_to(self.home)): path.read_bytes()
                for path in self.home.rglob('*') if path.is_file()}

    def test_one_choice_prepares_real_helpers_catalog_native_policy_and_optins(self):
        grant = dict(alias='data', path=str(self.data), writable=True)
        result = self.prepare(authorized_roots=[grant], file_access=True, copy_metadata=True, endpoint_binding=True)
        self.assertEqual(result['state'], 'configured')
        for field in ('ready', 'worker_ready', 'ssh_ready', 'service_installed'):
            self.assertFalse(result[field])
        self.assertEqual(result['helpers_prepared'], 27)
        self.assertEqual(json.loads(self.catalog.read_bytes())['local'], result['node_id'])
        intent = setup._read(self.journal / 'intent.json')
        receipt = setup._read(self.journal / 'prepared.json')
        for name in jobs.HELPERS:
            raw = (self.root / name).read_bytes()
            self.assertEqual(raw, Path(jobs.__file__).with_name(name).read_bytes())
            self.assertEqual(sha256(raw).hexdigest(), intent['source']['files'][name])
            self.assertEqual(receipt['helpers'][name], node_access._identity((self.root / name).stat()))
        self.assertEqual(receipt['database'], node_access._identity((self.root / 'jobs.sqlite3').stat()))
        self.assertTrue(all(type(value) is str for value in receipt['root'].values()))
        with self.database() as db:
            self.assertEqual(jobs.resource_policy.state_id(db), result['state_id'])
            observed, _ = node_access._before(node_owner_runtime(self.root), db)
            self.assertEqual(observed['profile'], 'full')
            self.assertTrue(observed['native_enabled'])
            self.assertTrue(all(observed[name]['enabled'] for name in ('large_file', 'copy_metadata', 'endpoint_binding')))
            self.assertFalse(observed['copy_io']['enabled'])
            self.assertEqual(db.execute('SELECT alias,directory,writable FROM file_roots').fetchone()[:], ('data', str(self.data), 1))
            self.assertEqual(db.execute('SELECT count(*) FROM programs').fetchone()[0], 0)
        self.assertFalse((self.root / 'worker.lock').exists())

    def test_defaults_derive_local_paths_without_uuid_or_key_questions(self):
        with patch.object(jobs, 'ROOT', self.root), patch.object(setup.nodes, 'registry_path', return_value=self.catalog), \
                patch.object(setup, '_service_markers', return_value=()):
            value = setup.setup('ask')
        self.assertEqual(value['state_root'], str(self.root))
        self.assertEqual(value['catalog'], str(self.catalog))
        with self.database() as db:
            self.assertEqual(db.execute('SELECT mode FROM policy').fetchone()[0], 'ask')
            self.assertEqual(db.execute('SELECT enabled FROM direct_execution_policy').fetchone()[0], 1)

    def test_existing_unowned_runtime_catalog_or_service_has_no_extra_effects(self):
        for target in ('root', 'catalog', 'service'):
            with self.subTest(target=target):
                sentinel = self.home / ('existing-' + target)
                sentinel.write_text('unrelated owner state')
                root = sentinel if target == 'root' else self.root
                catalog = sentinel if target == 'catalog' else self.catalog
                before = self.private_files()
                with patch.object(setup, '_service_markers', return_value=(sentinel,) if target == 'service' else ()), \
                        patch.object(jobs, 'initialize_schema', side_effect=AssertionError('No initialization')):
                    with self.assertRaises(setup.SetupConflict):
                        setup.setup('full', state_root=root, catalog=catalog)
                self.assertEqual(self.private_files(), before)
                self.assertFalse(self.journal.exists())

    @unittest.skipIf(jobs.WINDOWS, 'POSIX existing directory protections')
    def test_existing_owner_catalog_parent_modes_are_preserved(self):
        for mode in (0o755, 0o750):
            with self.subTest(mode=oct(mode)):
                case = self.home / str(mode)
                case.mkdir(mode=0o700)
                parent = case / 'catalog'
                parent.mkdir(mode=mode)
                parent.chmod(mode)
                value = setup.setup('full', state_root=case / 'runtime', catalog=parent / 'nodes.json')
                self.assertEqual(value['state'], 'configured')
                self.assertEqual(parent.stat().st_mode & 0o777, mode)

    def test_failure_before_intent_publication_does_not_leave_an_empty_journal(self):
        original_record = setup._record
        def fail_intent(path, value):
            if path.name == 'intent.json':
                raise OSError('fabricated intent persistence failure')
            return original_record(path, value)
        with patch.object(setup, '_record', side_effect=fail_intent):
            with self.assertRaises(OSError):
                self.prepare()
        self.assertFalse(self.root.exists())
        self.assertFalse(self.catalog.exists())
        self.assertFalse(self.journal.exists())
        self.assertEqual(list(self.journal.parent.glob('*.preparing-*')), [])
        self.assertEqual(self.prepare()['state'], 'configured')

    def test_unrelated_empty_journal_is_never_reclaimed(self):
        setup.STORE._directory(self.journal, create=True, private=True)
        with self.assertRaises(setup.SetupConflict):
            self.prepare()
        self.assertTrue(self.journal.is_dir())
        self.assertEqual(list(self.journal.iterdir()), [])
        self.assertFalse(self.root.exists())
        self.assertFalse(self.catalog.exists())

    def test_concurrent_intent_publication_observes_winner_without_reclaiming_it(self):
        publish = setup._publish_root
        winner = {}
        def race(stage, target):
            if target == self.journal and not winner:
                value = setup._read(stage / 'intent.json')
                value.update(operation_id=str(uuid4()), node_id=str(uuid4()), state_id=str(uuid4()))
                winner.update(value)
                competing = stage.parent / ('winner-' + uuid4().hex)
                setup.STORE._make_directory(competing)
                setup._record(competing / 'intent.json', value)
                publish(competing, target)
                raise FileExistsError('concurrent original intent won publication')
            return publish(stage, target)
        with patch.object(setup, '_publish_root', side_effect=race):
            result = self.prepare()
        for key in ('operation_id', 'node_id', 'state_id'):
            self.assertEqual(result[key], winner[key])
        self.assertEqual(setup._read(self.journal / 'intent.json'), winner)

    def test_invalid_labels_fail_before_mutation_and_blank_hostname_has_safe_default(self):
        for label in (' ', '\n', '\x00', 'x' * 121):
            with self.subTest(label=label), self.assertRaises(setup.SetupConflict):
                self.prepare(label=label)
            self.assertFalse(self.root.exists())
            self.assertFalse(self.journal.exists())
        with patch.object(setup.socket, 'gethostname', return_value=' \n\x00 '):
            self.prepare()
        self.assertEqual(json.loads(self.catalog.read_bytes())['nodes'][0]['label'], 'Local node')

    def test_partial_stage_resume_preserves_original_ids_and_confirmed_helpers(self):
        phases = ('intent_recorded', 'helpers_prepared', 'schema_prepared', 'root_published',
                  'catalog_published', 'owner_planned')
        for index, phase in enumerate(phases):
            with self.subTest(phase=phase):
                root = self.home / f'case-{index}' / 'runtime'
                catalog = self.home / f'case-{index}' / 'catalog' / 'nodes.json'
                journal = root.parent / '.runtime.local-setup'
                def fault(observed):
                    if observed == phase:
                        raise LostAcknowledgment(phase)
                with self.assertRaises(LostAcknowledgment):
                    setup.setup('full', state_root=root, catalog=catalog, _fault=fault)
                original = setup._read(journal / 'intent.json')
                folder = root if root.exists() else journal / 'runtime-prepared'
                helpers = {name: ((folder / name).stat().st_ino, (folder / name).stat().st_mtime_ns)
                           for name in jobs.HELPERS if (folder / name).exists()}
                value = setup.setup('full', state_root=root, catalog=catalog)
                for key in ('operation_id', 'node_id', 'state_id'):
                    self.assertEqual(value[key], original[key])
                for name, metadata in helpers.items():
                    self.assertEqual(((root / name).stat().st_ino, (root / name).stat().st_mtime_ns), metadata)

    def test_lost_apply_ack_observes_postimage_with_foreign_pending_and_running_jobs(self):
        def lose(phase):
            if phase == 'owner_applied':
                raise LostAcknowledgment('commit receipt lost')
        with self.assertRaises(LostAcknowledgment):
            self.prepare(_fault=lose)
        ids = []
        with self.database() as db:
            for state in ('pending', 'running'):
                key = str(uuid4()); ids.append(key)
                db.execute("INSERT INTO jobs VALUES(?, 'foreign', '[]', ?, NULL, 1, NULL)", (key, state))
        before = self.private_files()
        with patch.object(jobs, 'initialize', side_effect=AssertionError('No legacy init')), \
                patch.object(jobs, 'initialize_schema', side_effect=AssertionError('No schema replay')), \
                patch.object(node_access, 'plan', side_effect=AssertionError('No idle/replan')), \
                patch.object(node_access, 'apply', side_effect=AssertionError('No setter replay')):
            result = self.prepare()
        self.assertEqual(result['owner_configuration'], 'original_target_observed')
        self.assertEqual(self.private_files(), before)
        with self.database() as db:
            self.assertEqual([db.execute('SELECT state FROM jobs WHERE id=?', (key,)).fetchone()[0] for key in ids],
                             ['pending', 'running'])

    def test_changed_choices_helpers_state_or_mixed_policy_are_not_repaired(self):
        self.prepare()
        for changes in (dict(profile='ask'), dict(file_access=True)):
            with self.subTest(changes=changes):
                before = self.private_files()
                with self.assertRaises(setup.SetupConflict):
                    self.prepare(**changes)
                self.assertEqual(self.private_files(), before)
        with self.database() as db:
            db.execute('UPDATE direct_execution_policy SET enabled=0')
        before = self.private_files()
        with self.assertRaises(setup.SetupConflict):
            self.prepare()
        self.assertEqual(self.private_files(), before)
        with self.database() as db:
            db.execute('UPDATE direct_execution_policy SET enabled=1')
        (self.root / 'jobs.py').write_bytes(b'changed original helper')
        before = self.private_files()
        with self.assertRaises(setup.SetupConflict):
            self.prepare()
        self.assertEqual(self.private_files(), before)

    def test_atomic_schema_failure_rolls_back_and_never_resets_existing_database(self):
        database = self.home / 'fresh.sqlite3'
        state_id = str(uuid4())
        with patch.object(jobs, 'schema_scripts', return_value=('CREATE TABLE partial(x); THIS IS INVALID SQL;',)):
            with self.assertRaises(sqlite3.Error):
                jobs.initialize_schema(database, state_id=state_id)
        with closing(sqlite3.connect(database)) as db:
            self.assertIsNone(db.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone())
        jobs.initialize_schema(database, state_id=state_id)
        with self.assertRaises(ValueError):
            jobs.initialize_schema(database, state_id=str(uuid4()))
        self.assertEqual(setup._state(database), state_id)

    def test_existing_real_legacy_installation_is_not_adopted_or_reset(self):
        legacy = self.home / 'legacy-runtime'
        database = legacy / 'jobs.sqlite3'
        with patch.multiple(jobs, ROOT=legacy, DATABASE=database):
            jobs.initialize()
        key = str(uuid4())
        with node_access._database(database, write=True) as db:
            db.execute("INSERT INTO jobs VALUES(?, 'unrelated', '[]', 'pending', NULL, 1, NULL)", (key,))
        before = self.private_files()
        with self.assertRaises(setup.SetupConflict):
            setup.setup('full', state_root=legacy, catalog=self.catalog)
        self.assertEqual(self.private_files(), before)
        self.assertFalse((legacy.parent / '.legacy-runtime.local-setup').exists())
        with node_access._database(database, write=False) as db:
            self.assertEqual(db.execute('SELECT state FROM jobs WHERE id=?', (key,)).fetchone()[0], 'pending')

    def test_legacy_initialize_preserves_its_previous_cancellation_behavior(self):
        legacy = self.home / 'explicit-legacy-init'
        database = legacy / 'jobs.sqlite3'
        with patch.multiple(jobs, ROOT=legacy, DATABASE=database):
            jobs.initialize()
            with node_access._database(database, write=True) as db:
                key = str(uuid4())
                db.execute("INSERT INTO jobs VALUES(?, 'legacy', '[]', 'pending', NULL, 1, NULL)", (key,))
            jobs.initialize()
        with node_access._database(database, write=False) as db:
            self.assertEqual(db.execute('SELECT state FROM jobs WHERE id=?', (key,)).fetchone()[0], 'cancelled')
        self.assertTrue(all((legacy / name).read_bytes() == Path(jobs.__file__).with_name(name).read_bytes()
                            for name in jobs.HELPERS))

    def test_real_prepared_workers_execute_arbitrary_full_or_exactly_approved_ask(self):
        for profile in ('full', 'ask'):
            with self.subTest(profile=profile):
                home = self.home / profile
                setup.STORE._directory(home, private=True, create=True)
                root = home / ('AppData/Vincula-Jobs' if jobs.WINDOWS else '.local/share/vincula-jobs')
                configured = setup.setup(profile, state_root=root, catalog=home / 'config/nodes.json')
                # Only this child process sees the fixture's home/profile. No
                # global environment, account, installed service or node changes.
                environment = dict(os.environ, HOME=str(home), USERPROFILE=str(home), LOCALAPPDATA=str(home / 'AppData'))
                with (home / 'worker.log').open('wb') as log:
                    worker = subprocess.Popen([sys.executable, '-I', '-B', str(root / 'jobs.py'), 'worker'],
                                              env=environment, stdout=log, stderr=log)
                    try:
                        database = root / 'jobs.sqlite3'
                        deadline = time.monotonic() + 15
                        while True:
                            with node_access._database(database, write=False) as db:
                                seen = db.execute('SELECT 1 FROM worker_environment').fetchone()
                            if seen:
                                break
                            self.assertIsNone(worker.poll(), (home / 'worker.log').read_text(errors='replace'))
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(.025)
                        token, key = 'unregistered-' + str(uuid4()), str(uuid4())
                        marker = home / 'program-started'
                        program = ('import sys;from pathlib import Path;sys.stdout.reconfigure(encoding="utf-8");'
                                   'Path(sys.argv[2]).write_text("started");print(sys.argv[1]);'
                                   'print(sys.stdin.read());sys.exit(7)')
                        with node_access._database(database, write=True) as db:
                            manifest = jobs.direct_execution.queue(db, profile, key,
                                [sys.executable, '-c', program, token, str(marker)], cwd=str(home), stdin_text='literal input')
                        if profile == 'ask':
                            with node_access._database(database, write=True) as db:
                                self.assertEqual(db.execute('SELECT state FROM jobs WHERE id=?', (key,)).fetchone()[0], 'pending')
                                with self.assertRaises(ValueError):
                                    jobs.direct_execution.approve(db, key, '0' * 64)
                                self.assertFalse(marker.exists())
                                jobs.direct_execution.approve(db, key, manifest['sha256'])
                        deadline = time.monotonic() + 15
                        while True:
                            with node_access._database(database, write=False) as db:
                                result = {**jobs.job(db, key), **jobs.direct_execution.result(db, key)}
                            if result['state'] == 'completed':
                                break
                            self.assertLess(time.monotonic(), deadline, result)
                            time.sleep(.025)
                        self.assertEqual(result['exit_code'], 7)
                        self.assertEqual((root / (key + '.out')).read_text().splitlines(), [token, 'literal input'])
                        self.assertEqual(configured['profile'], profile)
                        with node_access._database(database, write=False) as db:
                            self.assertEqual(db.execute('SELECT mode FROM policy').fetchone()[0], profile)
                            self.assertEqual(db.execute('SELECT count(*) FROM programs').fetchone()[0], 0)
                    finally:
                        (root / 'worker.stop').touch()
                        self.assertEqual(worker.wait(timeout=15), 0, (home / 'worker.log').read_text(errors='replace'))


def node_owner_runtime(root):
    return setup.node_owner.runtime_for(root)


if __name__ == '__main__':
    unittest.main()
