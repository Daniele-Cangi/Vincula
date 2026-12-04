# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build and inspect real disposable Debian artifacts; never install a package."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import build_core_deb as deb
from build_core_release import git_executable, producer_executable


@unittest.skipUnless(shutil.which('dpkg-deb') and sys.platform == 'linux', 'Debian packaging tools require Linux')
class CoreDebTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-deb-qa-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.repo = self.base / 'repository'
        self.repo.mkdir()
        self.git('init', '-q')
        (self.repo / 'agent').mkdir()
        (self.repo / 'agent/jobs.py').write_bytes(b'committed runtime fixture\n')
        (self.repo / 'agent/linux_install.py').write_bytes(b'operator module fixture\n')
        (self.repo / 'agent/test_fixture.py').write_bytes(b'not shipped')
        (self.repo / 'LICENSE').write_bytes(b'license fixture\n')
        self.git('add', '.')
        self.git('-c', 'user.name=Package QA', '-c', 'user.email=qa@example.invalid', 'commit', '-qm', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()
        self.package = self.base / 'vincula-core_1.2.3-1_all.deb'

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], stderr=subprocess.PIPE)

    def build(self, **changes):
        return deb.build(self.repo, self.commit, self.package, version='1.2.3-1', **changes)

    def test_repository_packager_cannot_replace_the_installed_tool(self):
        trusted = producer_executable(self.repo, 'dpkg-deb')
        git = git_executable(self.repo)
        fake = self.repo / 'dpkg-deb'
        fake.write_bytes(b'#!/bin/sh\nexit 99\n')
        fake.chmod(0o755)
        search = os.pathsep.join((str(self.repo), '.', str(git.parent), str(trusted.parent)))
        with patch.dict(os.environ, {'PATH': search}):
            result = self.build()
        self.assertTrue(self.package.is_file())
        self.assertFalse(result['installed'])
        actual = subprocess.check_output([str(trusted), '--field', str(self.package), 'Package'])
        self.assertEqual(actual.strip(), b'vincula-core')

    def test_real_packager_never_executes_repository_tar_or_inherited_option_hooks(self):
        trusted = producer_executable(self.repo, 'dpkg-deb')
        git = git_executable(self.repo)
        binary = self.repo / 'bin'
        binary.mkdir()
        marker = self.base / 'repository-tar-executed'
        fake = binary / 'tar'
        fake.write_text('#!/usr/bin/python3\nfrom pathlib import Path\n'
                        + 'Path(' + repr(str(marker)) + ').write_text("unexpected execution")\nraise SystemExit(99)\n')
        fake.chmod(0o755)
        alias = self.base / 'aliased-repository-bin'
        alias.symlink_to(binary, target_is_directory=True)
        search = os.pathsep.join((str(binary), str(alias), '.', '', str(git.parent), str(trusted.parent)))
        inherited = {'PATH': search, 'TAR_OPTIONS': '--invalid-repository-option',
                     'DPKG_DEB_COMPRESSOR_TYPE': 'invalid-repository-compressor',
                     'DPKG_DEB_COMPRESSOR_LEVEL': 'invalid-repository-level',
                     'DPKG_PATH_PASSWD': str(self.repo / 'passwd'),
                     'DPKG_PATH_GROUP': str(self.repo / 'group'),
                     'XZ_OPT': '--invalid-repository-option', 'SOURCE_DATE_EPOCH': '1700000000'}
        execute = subprocess.run
        environments = []
        def capture(argv, **kwargs):
            if Path(argv[0]) == trusted:
                environments.append(dict(kwargs['env']))
            return execute(argv, **kwargs)
        with patch.dict(os.environ, inherited), patch.object(deb.subprocess, 'run', side_effect=capture):
            result = self.build()
            self.assertEqual(os.environ['PATH'], search)
            self.assertEqual(os.environ['TAR_OPTIONS'], inherited['TAR_OPTIONS'])
        self.assertFalse(marker.exists())
        self.assertFalse(result['installed'])
        self.assertEqual(len(environments), 1)
        environment = environments[0]
        self.assertEqual(set(environment), {'PATH', 'LANG', 'LC_ALL', 'HOME', 'TMPDIR', 'SOURCE_DATE_EPOCH'})
        self.assertEqual(environment['SOURCE_DATE_EPOCH'], '1700000000')
        for entry in environment['PATH'].split(os.pathsep):
            directory = Path(entry)
            self.assertTrue(directory.is_absolute())
            self.assertEqual(directory.resolve(), directory)
            self.assertFalse(directory.is_relative_to(self.repo))
            self.assertNotEqual(directory, Path.cwd().resolve())
        self.assertEqual(environment['HOME'], environment['TMPDIR'])
        self.assertTrue(Path(environment['HOME']).is_relative_to(self.base))
        raw = subprocess.check_output([str(trusted), '--fsys-tarfile', str(self.package)])
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            self.assertEqual(archive.extractfile('./usr/lib/vincula-core/source/agent/jobs.py').read(),
                             b'committed runtime fixture\n')
            self.assertTrue(all(entry.mtime <= 1700000000 for entry in archive.getmembers()))

    def test_packager_only_in_repository_fails_before_release_or_subprocess(self):
        fake = self.repo / 'dpkg-deb'
        fake.write_bytes(b'#!/bin/sh\nexit 99\n')
        fake.chmod(0o755)
        with patch.dict(os.environ, {'PATH': str(self.repo)}), \
                patch.object(deb, 'build_release') as release, patch.object(deb.subprocess, 'run') as execute:
            with self.assertRaises(FileNotFoundError):
                self.build()
            release.assert_not_called()
            execute.assert_not_called()
        self.assertFalse(self.package.exists())

    def test_actual_deb_has_root_ownership_modes_pinned_committed_source_and_no_scripts(self):
        (self.repo / 'agent/jobs.py').write_bytes(b'uncommitted replacement')
        result = self.build()
        self.assertEqual(result['source_commit'], self.commit)
        self.assertEqual(result['package_sha256'], sha256(self.package.read_bytes()).hexdigest())
        for field in ('installed', 'service_installed', 'ready'):
            self.assertFalse(result[field])
        raw = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', str(self.package)])
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            members = archive.getmembers()
            for entry in members:
                self.assertEqual((entry.uid, entry.gid), (0, 0), entry.name)
                expected = 0o755 if entry.isdir() or entry.name == './usr/bin/vincula-core' else 0o644
                self.assertEqual(entry.mode, expected, entry.name)
                self.assertNotIn('__pycache__', entry.name)
                self.assertFalse(entry.issym() or entry.islnk())
            prefix = './usr/lib/vincula-core/source/'
            manifest_raw = archive.extractfile(prefix + '_release-manifest.json').read()
            manifest = json.loads(manifest_raw)
            self.assertEqual(sha256(manifest_raw).hexdigest(), result['artifact_sha256'])
            self.assertEqual(result['artifact_sha256'], result['service_manifest_sha256'])
            self.assertEqual(archive.extractfile(prefix + 'agent/jobs.py').read(), b'committed runtime fixture\n')
            self.assertNotIn(prefix + 'agent/test_fixture.py', archive.getnames())
            for name, entry in manifest['files'].items():
                self.assertEqual(sha256(archive.extractfile(prefix + name).read()).hexdigest(), entry['sha256'])
            wrapper = archive.extractfile('./usr/bin/vincula-core').read().decode()
            self.assertTrue(wrapper.startswith('#!/usr/bin/python3 -I\n'))
            self.assertIn('sys.dont_write_bytecode = True', wrapper)
            self.assertIn(repr(result['artifact_sha256']), wrapper)
        control_raw = subprocess.check_output(['dpkg-deb', '--ctrl-tarfile', str(self.package)])
        with tarfile.open(fileobj=io.BytesIO(control_raw)) as archive:
            self.assertEqual([entry.name for entry in archive.getmembers() if entry.isfile()], ['./control'])
            control = archive.extractfile('./control').read().decode()
            self.assertIn('Depends: python3 (>= 3.10), systemd\n', control)
            self.assertIn('Recommends: python3-venv, python3-cryptography\n', control)
            self.assertIn('Architecture: all\n', control)

    def test_extracted_entrypoint_help_is_isolated_and_has_no_setup_effects(self):
        self.build()
        extracted = self.base / 'extracted'
        subprocess.run(['dpkg-deb', '--extract', str(self.package), str(extracted)], check=True)
        before = {str(path.relative_to(extracted)) for path in extracted.rglob('*')}
        environment = dict(os.environ, PYTHONPATH=str(self.base / 'untrusted'))
        result = subprocess.run([sys.executable, '-I', '-B', str(extracted / 'usr/bin/vincula-core'), '--help'],
                                capture_output=True, text=True, env=environment, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('prepare', result.stdout)
        self.assertIn('provision', result.stdout)
        self.assertEqual(before, {str(path.relative_to(extracted)) for path in extracted.rglob('*')})

    def test_existing_destination_and_missing_installer_are_refused(self):
        self.package.write_bytes(b'foreign artifact')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.build()
        self.assertEqual(self.package.read_bytes(), b'foreign artifact')
        self.package.unlink()
        self.git('rm', 'agent/linux_install.py')
        self.git('-c', 'user.name=Package QA', '-c', 'user.email=qa@example.invalid', 'commit', '-qm', 'older core')
        with self.assertRaisesRegex(ValueError, 'lacks the Linux'):
            deb.build(self.repo, 'HEAD', self.package, version='1.0')
        self.assertFalse(self.package.exists())


@unittest.skipUnless(sys.platform == 'linux', 'Linux package entrypoint')
class CoreDebBoundaryTests(unittest.TestCase):
    def test_metadata_and_artifact_paths_reject_options_controls_and_relative_paths(self):
        for name in ('--build', 'x', 'BadName', 'valid\nDepends: malicious', 'x' * 129):
            with self.subTest(name=name), self.assertRaises(ValueError):
                deb.package_identity(name, '1.0')
        for version in ('--build', 'x1', '1\nMaintainer: injected', '1-', 'x:1', '1-1:bad', '1' * 129,
                        '\u0661.0', '\uff11.0', '1:\u0661.0', '\u0662:1.0'):
            with self.subTest(version=version), self.assertRaises(ValueError):
                deb.package_identity('vincula-core', version)
        for version in ('1', '0.1.0-1', '2:1.0~rc1+test-3'):
            deb.package_identity('vincula-core', version)
        for path in ('relative.deb', '/tmp/../escape.deb', '/tmp/option\n.deb'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                deb.artifact_path(path)

    def test_reproducibility_epoch_is_ascii_bounded_and_other_environment_is_not_forwarded(self):
        with TemporaryDirectory(prefix='vincula-environment-qa-') as name:
            repository = Path(name).resolve()
            for value in ('-1', '1\n', '\u0661', '9' * 20, str(2 ** 63)):
                with self.subTest(epoch=value), patch.dict(os.environ, {'SOURCE_DATE_EPOCH': value}):
                    with self.assertRaisesRegex(ValueError, 'ASCII epoch'):
                        deb.packaging_environment(repository)

    def test_root_or_home_cwd_does_not_exclude_installed_tools_in_subdirectories(self):
        with TemporaryDirectory(prefix='vincula-cwd-path-qa-') as name:
            base = Path(name).resolve()
            repository = base / 'repository'
            repository.mkdir()
            home = base / 'home'
            installed = home / '.local/bin'
            installed.mkdir(parents=True)
            search = os.pathsep.join((str(installed), str(home), str(repository), '/usr/bin', '.', ''))
            with patch.dict(os.environ, {'PATH': search}), patch.object(Path, 'cwd', return_value=Path('/')):
                root_path = deb.packaging_environment(repository)['PATH'].split(os.pathsep)
            self.assertIn(str(Path('/usr/bin').resolve()), root_path)
            self.assertIn(str(installed), root_path)
            self.assertNotIn(str(repository), root_path)
            with patch.dict(os.environ, {'PATH': search}), patch.object(Path, 'cwd', return_value=home):
                home_path = deb.packaging_environment(repository)['PATH'].split(os.pathsep)
            self.assertIn(str(installed), home_path)
            self.assertNotIn(str(home), home_path)
            self.assertNotIn(str(repository), home_path)

    def wrapper(self):
        namespace = {'__name__': 'package_qa'}
        with patch.object(sys, 'dont_write_bytecode', False):
            exec(compile(deb.WRAPPER.replace('__MANIFEST_PIN__', repr('a' * 64)), 'vincula-core', 'exec'), namespace)
            self.assertTrue(sys.dont_write_bytecode)
        return namespace

    def test_wrapper_defaults_pin_source_and_preserves_explicit_owner_profile(self):
        namespace = self.wrapper()
        fake = SimpleNamespace(main=Mock(return_value=0))
        namespace['_verified_source'] = lambda: Path('/usr/lib/vincula-core/source')
        with patch.object(os, 'geteuid', return_value=1000), patch.object(sys, 'path', list(sys.path)), \
                patch.dict(sys.modules, {'linux_install': fake}):
            self.assertEqual(namespace['main'](['prepare', '--profile', 'full']), 0)
        fake.main.assert_called_once_with(['prepare', '--profile', 'full', '--manifest-sha256', 'a' * 64,
                                          '--release-dir', '/usr/lib/vincula-core/source'])
        fake.main.reset_mock()
        with patch.object(os, 'geteuid', return_value=0), patch.object(sys, 'path', list(sys.path)), \
                patch.dict(sys.modules, {'linux_install': fake}):
            self.assertEqual(namespace['main'](['install', '--profile', 'ask', '--owner', 'receiver']), 0)
        fake.main.assert_called_once_with(['install', '--profile', 'ask', '--manifest-sha256', 'a' * 64,
                                          '--owner', 'receiver'])
        fake.main.reset_mock()
        with patch.object(os, 'geteuid', return_value=0), patch.object(sys, 'path', list(sys.path)), \
                patch.dict(sys.modules, {'linux_install': fake}):
            self.assertEqual(namespace['main'](['install', '--profile', 'full', '--owner', 'receiver',
                                                '--link-openssh']), 0)
        fake.main.assert_called_once_with(['install', '--profile', 'full', '--manifest-sha256', 'a' * 64,
                                          '--owner', 'receiver', '--link-openssh'])

    def test_sdk_wrapper_uses_package_pin_and_no_receiver_profile(self):
        namespace = self.wrapper()
        fake = SimpleNamespace(main=Mock(return_value=0))
        namespace['_verified_source'] = lambda: Path('/usr/lib/vincula-core/source')
        with patch.object(os, 'geteuid', return_value=1000), patch.object(sys, 'path', list(sys.path)), \
                patch.dict(sys.modules, {'controller_sdk': fake}):
            self.assertEqual(namespace['main'](['prepare-sdk', '--catalog', '/private/nodes.json']), 0)
            self.assertEqual(namespace['main'](['mcp-serve']), 0)
        self.assertEqual(fake.main.call_args_list[0].args[0], ['prepare-sdk', '--release-dir',
            '/usr/lib/vincula-core/source', '--manifest-sha256', 'a' * 64, '--catalog', '/private/nodes.json'])
        self.assertEqual(fake.main.call_args_list[1].args[0], ['mcp-serve', '--release-dir',
            '/usr/lib/vincula-core/source', '--manifest-sha256', 'a' * 64])

    def test_provision_uses_one_admin_invocation_after_owner_preparation(self):
        for profile in ('ask', 'full'):
            with self.subTest(profile=profile):
                namespace = self.wrapper()
                namespace['_verified_source'] = lambda: Path('/usr/lib/vincula-core/source')
                checked = Mock()
                namespace['_protected'] = checked
                steps = Mock()
                steps.prepare.return_value = 0
                steps.install.return_value = SimpleNamespace(returncode=7)
                with patch.object(os, 'getuid', return_value=1000), patch.object(os, 'geteuid', return_value=1000), \
                        patch.object(sys, 'path', list(sys.path)), \
                        patch.object(namespace['pwd'], 'getpwuid', return_value=SimpleNamespace(pw_name='receiver')) as lookup, \
                        patch.object(subprocess, 'run', steps.install), \
                        patch.dict(sys.modules, {'linux_install': SimpleNamespace(main=steps.prepare)}):
                    self.assertEqual(namespace['main'](['provision', '--profile', profile]), 7)
                lookup.assert_called_once_with(1000)
                self.assertEqual([call.args[0] for call in checked.call_args_list],
                                 [Path('/usr/bin/sudo'), Path('/usr/bin/vincula-core')])
                self.assertEqual([call[0] for call in steps.mock_calls], ['prepare', 'install'])
                steps.prepare.assert_called_once_with(['prepare', '--profile', profile, '--manifest-sha256', 'a' * 64,
                                                      '--release-dir', '/usr/lib/vincula-core/source'])
                steps.install.assert_called_once_with(['/usr/bin/sudo', '-u', 'root', '--', '/usr/bin/vincula-core',
                                                      'install', '--owner=receiver', '--profile=' + profile,
                                                      '--link-openssh', '--reload-openssh'])

    def test_provision_never_elevates_after_failed_preparation_or_unprotected_launcher(self):
        namespace = self.wrapper()
        namespace['_verified_source'] = lambda: Path('/usr/lib/vincula-core/source')
        checked = Mock()
        namespace['_protected'] = checked
        setup = Mock(return_value=1)
        with patch.object(os, 'getuid', return_value=1000), patch.object(os, 'geteuid', return_value=1000), \
                patch.object(sys, 'path', list(sys.path)), \
                patch.object(namespace['pwd'], 'getpwuid', return_value=SimpleNamespace(pw_name='receiver')), \
                patch.object(subprocess, 'run') as admin, \
                patch.dict(sys.modules, {'linux_install': SimpleNamespace(main=setup)}):
            self.assertEqual(namespace['main'](['provision', '--profile', 'full']), 1)
            setup.assert_called_once()
            checked.side_effect = ValueError('package-source-not-OS-protected')
            with redirect_stdout(io.StringIO()):
                self.assertEqual(namespace['main'](['provision', '--profile', 'full']), 2)
            self.assertEqual(setup.call_count, 1)
            admin.assert_not_called()

    def test_join_wrapper_delegates_to_the_installed_owner_path(self):
        namespace = self.wrapper()
        fake = SimpleNamespace(main=Mock(return_value=0))
        namespace['_verified_source'] = lambda: Path('/usr/lib/vincula-core/source')
        with patch.object(os, 'geteuid', return_value=1000), patch.object(sys, 'path', list(sys.path)), \
                patch.dict(sys.modules, {'receiver_bootstrap': fake}):
            self.assertEqual(namespace['main'](['join']), 0)
            self.assertEqual(namespace['main'](['join', '--ssh-port', '2222']), 0)
            for argv in (['join', '--profile', 'full'], ['join', '--catalog', '/other/nodes.json'],
                         ['prepare', '--profile', 'full', '--ssh-port', '2222']):
                with self.subTest(argv=argv), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    namespace['main'](argv)
        self.assertEqual([call.args[0] for call in fake.main.call_args_list],
                         [['join', '--installed'], ['join', '--installed', '--ssh-port=2222']])

    def test_root_prepare_and_ambiguous_install_are_rejected_before_import(self):
        namespace = self.wrapper()
        check = Mock(side_effect=AssertionError('No package imports before owner choice'))
        namespace['_verified_source'] = check
        for argv in (['prepare', '--profile', 'full'], ['provision', '--profile', 'full'], ['join'],
                     ['install', '--profile', 'ask'],
                     ['install', '--profile', 'full', '--owner', 'receiver', '--python', '/tmp/foreign'],
                     ['install', '--profile', 'full', '--owner', 'receiver', '--reload-openssh'],
                     ['mcp-serve', '--link-openssh']):
            with self.subTest(argv=argv), patch.object(os, 'geteuid', return_value=0), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as failure:
                    namespace['main'](argv)
                self.assertEqual(failure.exception.code, 2)
        check.assert_not_called()

    def test_professional_wrapper_verifies_package_and_delegates_only_owner_pairing(self):
        namespace = self.wrapper()
        fake = SimpleNamespace(main=Mock(return_value=0))
        verification = Mock(return_value=Path('/usr/lib/vincula-core/source'))
        namespace['_verified_source'] = verification
        pair = ['pair', '--origin', 'origin', '--bind', '192.0.2.1', '--ticket-output', '/tmp/vincula ticket.json']
        with patch.object(sys, 'path', list(sys.path)), patch.dict(sys.modules, {'professional_desktop': fake}):
            with patch.object(os, 'geteuid', return_value=0), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    namespace['main'](['professional', 'options'])
            with patch.object(os, 'geteuid', return_value=1000):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    namespace['main'](['professional', 'join'])
                verification.assert_not_called()
                self.assertEqual(namespace['main'](['professional', 'options']), 0)
                self.assertEqual(namespace['main'](['professional', *pair]), 0)
                verification.side_effect = ValueError('package-payload-pin-mismatch')
                with redirect_stdout(io.StringIO()) as response:
                    self.assertEqual(namespace['main'](['professional', 'options']), 1)
                self.assertEqual(json.loads(response.getvalue())['state'], 'failed')
        self.assertEqual([call.args[0] for call in fake.main.call_args_list], [['options'], pair])

    def test_wrapper_rejects_unprotected_or_changed_sources_before_import(self):
        namespace = self.wrapper()
        with TemporaryDirectory(prefix='vincula-package-verification-') as directory:
            source = Path(directory)
            payload = source / 'agent/module.py'
            payload.parent.mkdir()
            payload.write_bytes(b'original')
            manifest = source / '_release-manifest.json'
            manifest.write_text(json.dumps({'files': {'agent/module.py': {'sha256': sha256(b'original').hexdigest()}}}))
            namespace['SOURCE'] = source
            namespace['PIN'] = sha256(manifest.read_bytes()).hexdigest()
            with self.assertRaises((ValueError, FileNotFoundError)):
                namespace['_verified_source']()
            namespace['_protected'] = lambda _path: None  # Ownership is independently refused above.
            self.assertEqual(namespace['_verified_source'](), source)
            payload.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'payload-pin'):
                namespace['_verified_source']()
            manifest.write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError, 'manifest-pin'):
                namespace['_verified_source']()


if __name__ == '__main__':
    unittest.main()
