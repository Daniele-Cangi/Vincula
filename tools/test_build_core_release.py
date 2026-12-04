# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from build_core_release import build, git, git_executable
from unittest.mock import patch


class CoreReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-release-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.git('init', '-q')
        (self.repo / 'agent').mkdir()
        (self.repo / 'agent/jobs.py').write_bytes(b'committed runtime\n')
        (self.repo / 'agent/test_fixture.py').write_bytes(b'not shipped')
        (self.repo / 'LICENSE').write_bytes(b'license fixture')
        self.git('add', '.')
        self.git('-c', 'user.name=Release QA', '-c', 'user.email=qa@example.invalid', 'commit', '-qm', 'fixture')
        self.commit = self.git('rev-parse', 'HEAD').decode().strip()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], stderr=subprocess.PIPE)

    def test_build_uses_committed_bytes_and_one_canonical_manifest_pin(self):
        (self.repo / 'agent/jobs.py').write_bytes(b'uncommitted replacement')
        destination = self.root / 'release'
        result = build(self.repo, self.commit, destination)
        self.assertEqual(self.commit, result['source_commit'])
        self.assertEqual(b'committed runtime\n', (destination / 'agent/jobs.py').read_bytes())
        self.assertFalse((destination / 'agent/test_fixture.py').exists())
        raw = (destination / '_release-manifest.json').read_bytes()
        self.assertEqual(raw, json.dumps(json.loads(raw), indent=2).encode())
        self.assertEqual(sha256(raw).hexdigest(), result['artifact_sha256'])
        self.assertEqual(result['artifact_sha256'], result['service_manifest_sha256'])
        self.assertFalse(result['installed'])

    def test_only_required_windows_transport_is_shipped(self):
        dock = self.repo / 'outputs/Windows Dock'
        dock.mkdir(parents=True)
        for name in ('windows_ssh.py', 'host.known_hosts', 'PowerShellRunner.cs', 'gui.py'):
            (dock / name).write_bytes(b'fixture')
        self.git('add', '.')
        self.git('-c', 'user.name=Release QA', '-c', 'user.email=qa@example.invalid', 'commit', '-qm', 'transport')
        destination = self.root / 'release'
        build(self.repo, 'HEAD', destination)
        self.assertEqual(['windows_ssh.py'], [path.name for path in (destination / 'outputs/Windows Dock').iterdir()])

    def test_existing_destination_is_never_replaced(self):
        destination = self.root / 'release'
        destination.mkdir()
        (destination / 'sentinel').write_bytes(b'keep')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            build(self.repo, self.commit, destination)
        self.assertEqual(b'keep', (destination / 'sentinel').read_bytes())

    def test_command_options_cannot_be_supplied_as_revisions_or_object_ids(self):
        attempts = [('resolve', '--output=payload'), ('resolve', 'HEAD\n--help'),
                    ('tree', '--exec-path=/tmp'), ('blob', '--filters'),
                    ('blob', 'a' * 40 + ' --batch'), ('execute', 'status')]
        with patch('build_core_release.subprocess.check_output') as execute:
            for operation, value in attempts:
                with self.subTest(operation=operation, value=value):
                    with self.assertRaises(ValueError):
                        git(self.repo, operation, value)
            execute.assert_not_called()

    def test_source_repository_executable_and_relative_path_are_not_used(self):
        trusted = git_executable(self.repo)
        unsafe = self.repo / 'bin'
        unsafe.mkdir()
        fake = unsafe / ('git.exe' if os.name == 'nt' else 'git')
        fake.write_bytes(b'not the installed Git executable')
        fake.chmod(0o755)
        search = os.pathsep.join((str(unsafe), '.', '', str(trusted.parent)))
        with patch.dict(os.environ, {'PATH': search}), patch('build_core_release.Path.cwd', return_value=unsafe):
            self.assertEqual(self.commit, git(self.repo, 'resolve', 'HEAD').decode().strip())
            self.assertEqual(trusted, git_executable(self.repo))

    def test_repository_only_path_never_launches_an_executable(self):
        fake = self.repo / ('git.exe' if os.name == 'nt' else 'git')
        fake.write_bytes(b'not Git')
        fake.chmod(0o755)
        with patch.dict(os.environ, {'PATH': str(self.repo)}), \
                patch('build_core_release.subprocess.check_output') as execute:
            with self.assertRaises(FileNotFoundError):
                git(self.repo, 'resolve', 'HEAD')
            execute.assert_not_called()

    def test_local_git_replacements_cannot_change_release_bytes(self):
        original = self.git('rev-parse', 'HEAD:agent/jobs.py').decode().strip()
        replacement = subprocess.check_output(['git', '-C', str(self.repo), 'hash-object', '-w', '--stdin'],
                                              input=b'local replacement bytes').decode().strip()
        self.git('replace', original, replacement)
        destination = self.root / 'release'
        build(self.repo, self.commit, destination)
        self.assertEqual(b'committed runtime\n', (destination / 'agent/jobs.py').read_bytes())

    def test_selected_symlink_is_rejected_without_publication(self):
        try:
            (self.repo / 'agent/linked.py').symlink_to('jobs.py')
        except OSError:
            self.skipTest('Creating symlinks is unavailable.')
        self.git('add', 'agent/linked.py')
        self.git('-c', 'user.name=Release QA', '-c', 'user.email=qa@example.invalid', 'commit', '-qm', 'link')
        with self.assertRaisesRegex(ValueError, 'nonregular'):
            build(self.repo, 'HEAD', self.root / 'release')
        self.assertFalse((self.root / 'release').exists())


if __name__ == '__main__':
    unittest.main()
