# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Compose real private preparation with an isolated receiver-service boundary."""

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

if sys.platform.startswith('linux'):
    import linux_install as install


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux local installer')
class LinuxInstallTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-linux-install-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.home = self.base / 'home'
        install.STORE._directory(self.home, create=True, private=True)
        self.account = SimpleNamespace(pw_name='receiver', pw_uid=os.getuid(), pw_gid=os.getgid(), pw_dir=str(self.home))
        self.source = self.base / 'source'
        (self.source / 'agent').mkdir(parents=True)
        files = {}
        for name in install.REQUIRED:
            raw = Path(install.__file__).with_name(name).read_bytes()
            (self.source / 'agent' / name).write_bytes(raw)
            files['agent/' + name] = {'sha256': sha256(raw).hexdigest()}
        self.manifest = {'source_commit': 'b' * 40, 'files': files}
        # Deliberately noncanonical: Discovery/operator pin and legacy pin differ.
        (self.source / install.MANIFEST).write_text(json.dumps(self.manifest) + '\n')
        self.pin = sha256((self.source / install.MANIFEST).read_bytes()).hexdigest()
        self.directory, self.root, self.catalog = install.paths(self.account)
        markers = patch.object(install, 'service_markers', return_value=[self.base / 'system/worker.service'])
        markers.start()
        self.addCleanup(markers.stop)

    def prepare(self, profile='full', **changes):
        return install.prepare(self.source, self.pin, profile, _account=self.account, **changes)

    def observe(self):
        with closing(sqlite3.connect(self.root / 'jobs.sqlite3')) as database:
            return (database.execute('SELECT mode FROM policy').fetchone()[0],
                    database.execute('SELECT enabled FROM direct_execution_policy').fetchone()[0],
                    database.execute('SELECT state_id FROM resource_identity').fetchone()[0])

    def test_real_prepare_pins_final_source_separates_ids_and_does_not_claim_remote_ready(self):
        discovery = str(uuid4())
        prepared = self.prepare('ask', discovery_node_id=discovery)
        release = Path(prepared['release'])
        self.assertNotEqual(prepared['artifact_sha256'], prepared['service_manifest_sha256'])
        self.assertNotEqual(prepared['core']['node_id'], discovery)
        self.assertNotEqual(prepared['operation_id'], prepared['core']['operation_id'])
        self.assertEqual(prepared['discovery_authorization'], 'not_verified_by_installer')
        self.assertEqual(prepared['helpers_prepared'], 27)
        self.assertEqual(self.observe()[:2], ('ask', 1))
        for name in install.core_service.HELPERS:
            self.assertEqual((self.root / name).read_bytes(), (release / 'agent' / name).read_bytes())
        local_intent = json.loads((self.root.parent / '.vincula-jobs.local-setup/intent.json').read_bytes())
        self.assertEqual(local_intent['source']['path'], str(release / 'agent'))
        self.assertEqual((release / install.MANIFEST).read_bytes(), (self.source / install.MANIFEST).read_bytes())
        self.assertEqual({str(path.relative_to(release)) for path in release.rglob('*') if path.is_file()},
                         {*self.manifest['files'], install.MANIFEST})
        for name in ('ready', 'service_installed', 'worker_ready', 'ssh_ready', 'execution_verified', 'headless_verified'):
            self.assertFalse(prepared[name])

    def test_failures_after_publication_or_preparation_resume_original_ids_without_replacement(self):
        for phase in ('release_published', 'owner_prepared', 'prepared_recorded'):
            with self.subTest(phase=phase), TemporaryDirectory(dir=self.base) as temp:
                home = Path(temp)
                account = SimpleNamespace(**{**vars(self.account), 'pw_dir': str(home)})
                def fault(seen):
                    if seen == phase:
                        raise RuntimeError('lost acknowledgment')
                with self.assertRaisesRegex(RuntimeError, 'lost acknowledgment'):
                    install.prepare(self.source, self.pin, 'full', _account=account, _fault=fault)
                directory, root, _ = install.paths(account)
                original = json.loads((directory / install.INTENT).read_bytes())
                release = directory / ('release-' + self.pin)
                before = {name: (release / 'agent' / name).stat().st_ino for name in install.REQUIRED}
                local = root.parent / '.vincula-jobs.local-setup/intent.json'
                prior_ids = json.loads(local.read_bytes()) if local.exists() else None
                resumed = install.prepare(self.source, self.pin, 'full', _account=account)
                self.assertEqual(resumed['operation_id'], original['operation_id'])
                self.assertEqual(before, {name: (release / 'agent' / name).stat().st_ino for name in install.REQUIRED})
                if prior_ids:
                    self.assertEqual(resumed['core'], {key: prior_ids[key] for key in ('operation_id', 'node_id', 'state_id')})
                self.assertEqual(install.prepare(self.source, self.pin, 'full', _account=account), resumed)

    def test_wrong_pin_missing_closure_and_existing_installations_have_no_extra_effects(self):
        with self.assertRaises(ValueError):
            install.prepare(self.source, '0' * 64, 'full', _account=self.account)
        self.assertEqual(list(self.home.iterdir()), [])
        for target in (self.root, self.catalog, self.directory):
            with self.subTest(target=target):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'foreign state')
                with self.assertRaises((ValueError, OSError)):
                    self.prepare()
                self.assertEqual(target.read_bytes(), b'foreign state')
                self.assertFalse((self.directory / install.INTENT).exists())
                target.unlink()
        document = {**self.manifest, 'files': {}}
        (self.source / install.MANIFEST).write_text(json.dumps(document))
        self.pin = sha256((self.source / install.MANIFEST).read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.directory.exists())

    def test_owner_choice_and_copied_payload_changes_are_not_silently_repaired(self):
        prepared = self.prepare()
        original = (self.directory / install.INTENT).read_bytes()
        with self.assertRaisesRegex(ValueError, 'choices differ'):
            self.prepare('ask')
        self.assertEqual((self.directory / install.INTENT).read_bytes(), original)
        helper = Path(prepared['release']) / 'agent/jobs.py'
        helper.write_bytes(b'foreign bytes')
        with self.assertRaisesRegex(ValueError, 'payload'):
            self.prepare()
        self.assertEqual(helper.read_bytes(), b'foreign bytes')

    def test_association_uses_an_activated_upgrade_without_replacing_installation_identity(self):
        import receiver_bootstrap as receiver

        prepared = self.prepare()
        state_id = prepared['core']['state_id']
        intent = (self.directory / install.INTENT).read_bytes()
        old_capability = install.core_service.release_io_capability(self.manifest)

        helper = self.source / 'agent/jobs.py'
        helper.write_bytes(helper.read_bytes() + b'\n# Updated worker fixture.\n')
        self.manifest['files']['agent/jobs.py']['sha256'] = sha256(helper.read_bytes()).hexdigest()
        self.manifest['source_commit'] = 'c' * 40
        (self.source / install.MANIFEST).write_bytes(install.canonical(self.manifest))
        pin = sha256((self.source / install.MANIFEST).read_bytes()).hexdigest()
        new_capability = install.core_service.release_io_capability(self.manifest)
        database = self.root / install.DATABASE_NAME

        def attest(capability):
            generation = str(uuid4())
            with receiver.jobs.transaction() as db:
                receiver.jobs.resource_policy.worker_start(db, generation, platform='linux')
                receiver.jobs.copy_io_state.worker_seen(db, generation, capability, expected_state_id=state_id)
            return generation

        with patch.object(receiver, '__file__', str(self.source / 'agent/receiver_bootstrap.py')), \
                patch.object(Path, 'home', return_value=self.home), \
                patch('pwd.getpwuid', return_value=self.account), \
                patch.multiple(receiver.jobs, ROOT=self.root, DATABASE=database):
            with self.assertRaisesRegex(ValueError, 'installed Core helper differs'):
                receiver.installed_receiver()
            (self.root / 'jobs.py').write_bytes(helper.read_bytes())
            installed = receiver.installed_receiver()
            self.assertEqual((installed.pin, installed.state_id, installed.catalog), (pin, state_id, self.catalog))
            attest(old_capability)
            with self.assertRaisesRegex(ValueError, 'Activate the verified Core release'):
                receiver.require_installed_worker(installed)
            generation = attest(new_capability)
            self.assertEqual(receiver.require_installed_worker(installed)['worker']['generation'], generation)

        self.assertEqual((self.directory / install.INTENT).read_bytes(), intent)
        self.assertEqual(self.observe(), ('full', 1, state_id))

    def test_copied_payload_is_reverified_before_publication_or_execution(self):
        original = install.shutil.copyfileobj
        calls = []
        def corrupt(source, target, length):
            original(source, target, length)
            if not calls:
                target.write(b'changed after initial verification')
            calls.append(True)
        with patch.object(install.shutil, 'copyfileobj', side_effect=corrupt), patch.object(install, 'owner_prepare') as execute:
            with self.assertRaisesRegex(ValueError, 'payload'):
                self.prepare()
            execute.assert_not_called()
        self.assertFalse((self.directory / ('release-' + self.pin)).exists())
        self.assertFalse(self.root.exists())
        self.assertTrue(self.prepare()['prepared'])

    def test_completed_prepare_observes_d8_alias_and_foreign_active_job_without_setters(self):
        prepared = self.prepare()
        catalog = json.loads(self.catalog.read_bytes())
        catalog['nodes'][0]['aliases'] = ['discovery-' + uuid4().hex]
        self.catalog.write_bytes(json.dumps(catalog).encode())
        foreign = str(uuid4())
        with closing(sqlite3.connect(self.root / 'jobs.sqlite3')) as database, database:
            database.execute("INSERT INTO jobs(id,program,argv,state,created) VALUES(?, 'foreign', '[]', 'running', 1)", (foreign,))
        with patch.object(install, 'owner_prepare', side_effect=AssertionError('must not rerun local_setup')):
            resumed = self.prepare()
        self.assertEqual(resumed, prepared)
        self.assertEqual(json.loads(self.catalog.read_bytes()), catalog)
        with closing(sqlite3.connect(self.root / 'jobs.sqlite3')) as database:
            self.assertEqual(database.execute('SELECT state,argv FROM jobs WHERE id=?', (foreign,)).fetchone(), ('running', '[]'))

    def test_lost_owner_ack_recovers_child_evidence_with_d8_alias_and_foreign_running_job(self):
        def fault(phase):
            if phase == 'owner_prepared':
                raise RuntimeError('lost child acknowledgment')
        with self.assertRaisesRegex(RuntimeError, 'lost child acknowledgment'):
            self.prepare(_fault=fault)
        self.assertFalse((self.directory / 'prepared.json').exists())
        journal = self.root.parent / '.vincula-jobs.local-setup'
        child = json.loads((journal / install.INTENT).read_bytes())
        composer = (self.directory / install.INTENT).read_bytes()
        catalog = json.loads(self.catalog.read_bytes())
        catalog['nodes'][0]['aliases'] = ['discovery-' + uuid4().hex]
        self.catalog.write_bytes(json.dumps(catalog).encode())
        foreign = str(uuid4())
        with closing(sqlite3.connect(self.root / 'jobs.sqlite3')) as database, database:
            database.execute("INSERT INTO jobs(id,program,argv,state,created) VALUES(?, 'foreign', '[]', 'running', 1)", (foreign,))
        before = {path.name: path.stat().st_ino for path in self.root.iterdir() if path.is_file()}
        import local_setup
        with patch.object(install, 'owner_prepare', side_effect=AssertionError('no child replay')), \
                patch.object(local_setup, '_owner_access', side_effect=AssertionError('no owner setter')), \
                patch.object(local_setup.node_access, 'plan', side_effect=AssertionError('no new plan')), \
                patch.object(local_setup.node_access, 'apply', side_effect=AssertionError('no apply')):
            resumed = self.prepare()
        self.assertEqual(resumed['core'], {key: child[key] for key in ('node_id', 'state_id', 'operation_id')})
        self.assertEqual((self.directory / install.INTENT).read_bytes(), composer)
        self.assertEqual(json.loads(self.catalog.read_bytes()), catalog)
        self.assertEqual(before, {path.name: path.stat().st_ino for path in self.root.iterdir() if path.is_file()})
        with closing(sqlite3.connect(self.root / 'jobs.sqlite3')) as database:
            self.assertEqual(database.execute('SELECT state,argv FROM jobs WHERE id=?', (foreign,)).fetchone(), ('running', '[]'))
        self.assertEqual(self.prepare(), resumed)

    def test_lost_owner_ack_refuses_foreign_child_identity_helpers_and_mixed_postimage(self):
        for changed in ('source', 'database', 'helper', 'postimage', 'plan_identity', 'saved_postimage'):
            with self.subTest(changed=changed), TemporaryDirectory(dir=self.base) as temp:
                account = SimpleNamespace(**{**vars(self.account), 'pw_dir': temp})
                def fault(phase):
                    if phase == 'owner_prepared':
                        raise RuntimeError('lost child acknowledgment')
                with self.assertRaises(RuntimeError):
                    install.prepare(self.source, self.pin, 'full', _account=account, _fault=fault)
                directory, root, _ = install.paths(account)
                journal = root.parent / '.vincula-jobs.local-setup'
                if changed == 'source':
                    path = journal / install.INTENT
                    value = json.loads(path.read_bytes())
                    value['source']['path'] = str(self.source / 'agent')
                    path.write_bytes(install.canonical(value))
                elif changed in ('database', 'helper'):
                    path = root / ('jobs.sqlite3' if changed == 'database' else 'jobs.py')
                    replacement = root / 'replacement'
                    replacement.write_bytes(path.read_bytes())
                    replacement.chmod(0o600)
                    replacement.replace(path)
                elif changed == 'postimage':
                    with closing(sqlite3.connect(root / 'jobs.sqlite3')) as database, database:
                        database.execute('UPDATE direct_execution_policy SET enabled=0 WHERE id=1')
                        # Profile remains full, so this is not the original ask+disabled preimage.
                else:
                    path = journal / 'owner-plan.json'
                    saved = json.loads(path.read_bytes())
                    if changed == 'plan_identity':
                        saved['planned']['plan']['operation_id'] = str(uuid4())
                        saved['planned']['plan_sha256'] = sha256(install.canonical(saved['planned']['plan'])).hexdigest()
                    else:
                        saved['postimage']['profile'] = 'ask'
                    path.write_bytes(install.canonical(saved))
                with patch.object(install, 'owner_prepare', side_effect=AssertionError('foreign state must not be adopted')):
                    with self.assertRaises(ValueError):
                        install.prepare(self.source, self.pin, 'full', _account=account)
                self.assertFalse((directory / 'prepared.json').exists())

    def test_manifest_reread_and_existing_service_are_rejected_before_publication(self):
        read = install.professional._manifest_bytes
        calls = []
        def changed(directory):
            raw = read(directory)
            calls.append(True)
            return raw + b' ' if len(calls) == 3 else raw
        with patch.object(install.professional, '_manifest_bytes', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'parsed manifest'):
                self.prepare()
        self.assertFalse(self.directory.exists())
        marker = self.base / 'system/worker.service'
        marker.parent.mkdir()
        marker.write_text('foreign service')
        with self.assertRaisesRegex(ValueError, 'existing worker service'):
            self.prepare()
        self.assertFalse(self.directory.exists())
        self.assertEqual(marker.read_text(), 'foreign service')

    def test_elevated_phase_uses_original_owner_path_and_existing_service_api(self):
        prepared = self.prepare('ask', worker_path='/usr/local/bin:/usr/bin:/bin')
        calls = []
        account = self.account
        class FakeService:
            def __init__(self, settings):
                calls.append(settings)
                # Exercise the actual service's manifest/helper checks and unit formatting.
                real = install.core_service.Installer(settings, account=account)
                real._verify_release()
                self.unit = real.payloads(settings.worker_path)[real.unit_file]
            def install(self):
                return {'applied': True, 'worker_running': True, 'reboot_verified': False}
        with patch.object(install.os, 'geteuid', return_value=0), patch.object(install, 'trusted_operator') as trust:
            ready = install.install('receiver', self.pin, 'ask', _account=account, _service_factory=FakeService)
            trust.assert_called_once()
        self.assertEqual(calls[0].access, 'ask')
        self.assertEqual(calls[0].native_execution, 'enable')
        self.assertEqual(calls[0].worker_path, '/usr/local/bin:/usr/bin:/bin')
        self.assertEqual(calls[0].manifest_sha256, prepared['service_manifest_sha256'])
        self.assertEqual(ready['core'], prepared['core'])
        self.assertTrue(ready['service_installed'])
        for name in ('ready', 'ssh_ready', 'execution_verified', 'headless_verified'):
            self.assertFalse(ready[name])
        with patch.object(install.os, 'geteuid', return_value=0), patch.object(install, 'trusted_operator'), \
                patch.object(install.core_service.Installer, 'install') as invoke:
            with self.assertRaisesRegex(ValueError, 'choices differ'):
                install.install('receiver', self.pin, 'full', _account=account)
            invoke.assert_not_called()

    def test_install_requires_explicit_elevation_and_trusted_os_entrypoint(self):
        with patch.object(install.os, 'geteuid', return_value=1234), patch.object(install, 'trusted_operator') as trust:
            with self.assertRaisesRegex(ValueError, 'root authorization'):
                install.install('receiver', self.pin, 'full')
            trust.assert_not_called()
        with patch.object(install.os, 'geteuid', return_value=0), patch.object(install.core_service, 'root_owned', side_effect=ValueError('not OS protected')):
            with self.assertRaisesRegex(ValueError, 'OS protected'):
                install.install('receiver', self.pin, 'full')

    def test_links_openssh_after_worker_install_and_keeps_transport_verification_separate(self):
        self.prepare()
        calls = []

        class FakeSSH:
            def __init__(self, owner, path):
                calls.append((owner, path))

            def plan(self):
                calls.append("ssh preflight")

            def install(self, *, reload_listener):
                calls.append(("ssh configuration", reload_listener))
                return {"configured": True, "changed": True, "reload_performed": reload_listener}

        class FakeService:
            def __init__(self, _settings):
                pass

            def install(self):
                calls.append("worker install")
                return {"applied": True, "worker_running": True}

        with patch.object(install.os, 'geteuid', return_value=0), patch.object(install, 'trusted_operator'):
            response = install.install('receiver', self.pin, 'full', link_openssh=True, reload_openssh=True,
                                       _account=self.account,
                                       _service_factory=FakeService, _openssh_factory=FakeSSH)
        self.assertEqual(calls, [('receiver', self.root / 'core-authorized-keys'),
                                 'ssh preflight', 'worker install', ('ssh configuration', True)])
        self.assertTrue(response['ok'])
        self.assertTrue(response['ssh_configuration']['configured'])
        self.assertTrue(response['ssh_configuration']['reload_performed'])
        self.assertFalse(response['ssh_ready'])

    def test_owner_launch_rejects_malformed_inputs_before_effects_and_binds_valid_data(self):
        invalid = [dict(profile='--profile=full'), dict(python='-c'),
                   dict(python=str(self.base / 'missing-python')),
                   dict(python=sys.executable + '\n'), dict(release_directory=str(self.source) + '\n')]
        with patch.object(install.subprocess, 'run') as launch:
            for changes in invalid:
                with self.subTest(changes=changes):
                    arguments = dict(release_directory=self.source, approved_sha256=self.pin,
                                     profile='full', _account=self.account)
                    arguments.update(changes)
                    with self.assertRaises(ValueError):
                        install.prepare(**arguments)
                    launch.assert_not_called()
                    self.assertEqual(list(self.home.iterdir()), [])
        request = install.owner_request(self.account, self.source, self.pin, 'full', sys.executable, '/usr/bin:/bin', None)
        with patch.object(install.subprocess, 'run') as launch:
            for root, catalog, changes in ((self.root, self.catalog, {'profile': '--help'}),
                                           (self.root, self.catalog, {'python': '-c'}),
                                           (Path(str(self.root) + '\n'), self.catalog, {}),
                                           (self.root, Path('--catalog'), {})):
                with self.subTest(root=root, catalog=catalog, changes=changes):
                    with self.assertRaises(ValueError):
                        install.owner_prepare(self.source, root, catalog, {**request, **changes})
                    launch.assert_not_called()
        custom = self.base / 'custom Python --profile=ask'
        custom.symlink_to(sys.executable)
        core = {name: str(uuid4()) for name in ('node_id', 'state_id', 'operation_id')}
        response = dict(ok=True, state='configured', profile='full', helpers_prepared=27, **core)
        with patch.object(install.subprocess, 'run', return_value=SimpleNamespace(stdout=json.dumps(response).encode())) as launch:
            self.assertEqual(install.owner_prepare(self.source, self.root, self.catalog, {**request, 'python': str(custom)}), core)
        self.assertEqual(launch.call_args.args[0], [str(custom), '-I', '-B', str(self.source / 'agent/local_setup.py'),
                         '--profile=full', '--state-root=' + str(self.root), '--catalog=' + str(self.catalog)])
        self.assertNotIn('shell', launch.call_args.kwargs)

    def test_service_failure_can_retry_original_preparation_without_reexecuting_owner_setup(self):
        prepared = self.prepare()
        original = (self.directory / 'prepared.json').read_bytes()
        attempts = []
        class FakeService:
            def __init__(self, settings):
                attempts.append(settings)
            def install(self):
                if len(attempts) == 1:
                    return {'applied': False, 'error_class': 'RuntimeError', 'rollback': True}
                return {'applied': True, 'worker_running': True}
        with patch.object(install.os, 'geteuid', return_value=0), patch.object(install, 'trusted_operator'), \
                patch.object(install, 'owner_prepare', side_effect=AssertionError('no setter replay')):
            failed = install.install('receiver', self.pin, 'full', _account=self.account, _service_factory=FakeService)
            self.assertFalse(failed['ok'])
            self.assertFalse(failed['service_installed'])
            resumed = install.install('receiver', self.pin, 'full', _account=self.account, _service_factory=FakeService)
        self.assertTrue(resumed['ok'])
        self.assertEqual(resumed['operation_id'], prepared['operation_id'])
        self.assertEqual(resumed['core'], prepared['core'])
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual((self.directory / 'prepared.json').read_bytes(), original)

    def test_real_prepared_runtime_executes_full_or_exactly_approved_ask_without_registered_program(self):
        for profile in ('full', 'ask'):
            with self.subTest(profile=profile), TemporaryDirectory(dir=self.base) as temp:
                account = SimpleNamespace(**{**vars(self.account), 'pw_dir': temp})
                prepared = install.prepare(self.source, self.pin, profile, _account=account)
                _, root, _ = install.paths(account)
                import jobs
                import node_access
                environment = dict(os.environ, HOME=temp)
                with (Path(temp) / 'worker.log').open('wb') as log:
                    worker = subprocess.Popen([sys.executable, '-I', '-B', str(root / 'jobs.py'), 'worker'],
                                              env=environment, stdout=log, stderr=log)
                    try:
                        key = str(uuid4())
                        deadline = time.monotonic() + 15
                        while True:
                            with node_access._database(root / 'jobs.sqlite3', write=False) as database:
                                observed = database.execute('SELECT 1 FROM worker_environment').fetchone()
                            if observed:
                                break
                            self.assertIsNone(worker.poll(), (Path(temp) / 'worker.log').read_text())
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(.025)
                        with node_access._database(root / 'jobs.sqlite3', write=True) as database:
                            native = jobs.direct_execution.queue(database, profile, key,
                                [sys.executable, '-c', 'import sys;print("composed installer");sys.exit(7)'], cwd=temp)
                        if profile == 'ask':
                            with node_access._database(root / 'jobs.sqlite3', write=True) as database:
                                self.assertEqual(database.execute('SELECT state FROM jobs WHERE id=?', (key,)).fetchone()[0], 'pending')
                                jobs.direct_execution.approve(database, key, native['sha256'])
                        deadline = time.monotonic() + 15
                        while True:
                            with node_access._database(root / 'jobs.sqlite3', write=False) as database:
                                row = jobs.job(database, key)
                            if row['state'] == 'completed':
                                break
                            self.assertIsNone(worker.poll(), (Path(temp) / 'worker.log').read_text())
                            self.assertLess(time.monotonic(), deadline, row)
                            time.sleep(.025)
                        self.assertEqual(row['exit_code'], 7)
                        self.assertEqual((root / (key + '.out')).read_text(), 'composed installer\n')
                        self.assertEqual(prepared['core']['state_id'], install.private_read(
                            root.parent / '.vincula-jobs.local-setup/intent.json', account)['state_id'])
                    finally:
                        subprocess.run([sys.executable, '-I', '-B', str(root / 'jobs.py'), 'shutdown'],
                                       env=environment, capture_output=True, timeout=10, check=True)
                        try:
                            worker.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            worker.terminate()
                            worker.wait(timeout=10)
                        self.assertEqual(worker.returncode, 0)


if __name__ == '__main__':
    unittest.main()
