# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Pinned private GUI fixtures; no real executable, registry write or UI action."""

from contextlib import contextmanager, redirect_stdout
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import gui_launcher as launcher


class GuiLauncherTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-launcher-test-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.support = self.base / 'support'
        self.support.mkdir()
        stage = self.base / 'version'
        (stage / 'agent').mkdir(parents=True)
        (stage / 'outputs/Linux Dock').mkdir(parents=True)
        (stage / 'outputs/Windows Dock').mkdir(parents=True)
        support_raw = b'fixture support helper\n'
        (self.support / 'helper.py').write_bytes(support_raw)
        (stage / 'agent/helper.py').write_bytes(support_raw)
        support_pin = sha256(b'fixture support bundle').hexdigest()
        (self.support / 'support.json').write_text(json.dumps({'bundle_sha256': support_pin}))
        registry = str(self.base / 'catalog/nodes.json')
        (self.support / 'catalog.json').write_text(json.dumps({'registry': registry}))
        self.config = {'desktop_root': str(self.support), 'python': sys.executable, 'registry': registry}
        (stage / 'launch.json').write_text(json.dumps(self.config))
        (stage / 'outputs/Linux Dock/LinuxDock.cs').write_bytes(b'fixture native source')
        (stage / 'outputs/Windows Dock/windows-dock.py').write_bytes(b'fixture GTK source')
        exe = stage / 'outputs/Linux Dock/Linux Dock.exe'
        exe.write_bytes(b'verified native GUI fixture, never executed')
        files = ('launch.json', 'outputs/Linux Dock/LinuxDock.cs', 'outputs/Windows Dock/windows-dock.py')
        manifest = {'files': {name: launcher.sha(stage / name) for name in files},
                    'support_sha256': support_pin,
                    'support_manifest': {'files': {'helper.py': sha256(support_raw).hexdigest()}},
                    'native_exe_sha256': launcher.sha(exe)}
        (stage / 'gui-manifest.json').write_text(json.dumps(manifest))
        self.root = self.base / launcher.sha(stage / 'gui-manifest.json')
        stage.rename(self.root)
        self.selection = patch.object(launcher, 'root', self.root)
        self.selection.start()
        self.addCleanup(self.selection.stop)
        self.windows = patch.object(launcher, '_is_windows', return_value=True)
        self.windows.start()
        self.addCleanup(self.windows.stop)
        @contextmanager
        def open_key(_hive, _path):
            yield 'fixture registry key'
        self.registry = SimpleNamespace(HKEY_CURRENT_USER=1, REG_DWORD=4,
                                        OpenKey=Mock(side_effect=open_key), QueryValueEx=Mock(return_value=(0, 4)))
        modules = patch.dict(sys.modules, {'winreg': self.registry})
        modules.start()
        self.addCleanup(modules.stop)

    def test_verified_second_windows_launch_delegates_to_native_activation(self):
        with patch.object(launcher.subprocess, 'call', return_value=0) as call, \
                patch.object(launcher.ctypes, 'WinDLL', create=True, side_effect=AssertionError('No launcher mutex query')):
            self.assertEqual(0, launcher.run())
            self.assertEqual(0, launcher.run())
        self.assertEqual(2, call.call_count)
        for request in call.call_args_list:
            exe = self.root / 'outputs/Linux Dock/Linux Dock.exe'
            self.assertEqual(([str(exe)],), request.args)
            self.assertEqual(exe.parent, request.kwargs['cwd'])
            env = request.kwargs['env']
            self.assertEqual(str(self.root), env['VINCULA_RUNTIME'])
            self.assertEqual(str(self.support), env['VINCULA_DESKTOP_RUNTIME'])
            self.assertEqual(self.config['python'], env['VINCULA_PYTHON'])
            self.assertEqual(self.config['registry'], env['VINCULA_NODE_REGISTRY'])
            self.assertEqual('1', env['PYTHONDONTWRITEBYTECODE'])
            self.assertEqual('1', env['PYTHONNOUSERSITE'])
        self.registry.OpenKey.assert_called_with(1, r'Software\Vincula\Linux Dock')
        self.registry.QueryValueEx.assert_called_with('fixture registry key', 'AutoConnectInput')

    def failure(self, code):
        output = io.StringIO()
        box = Mock(return_value=1)
        with redirect_stdout(output), patch.object(launcher.subprocess, 'call') as call, \
                patch.object(launcher.ctypes, 'WinDLL', create=True,
                             return_value=SimpleNamespace(MessageBoxW=box)):
            self.assertEqual(2, launcher.run())
        call.assert_not_called()
        self.assertEqual({'gui_launch_failed': code}, json.loads(output.getvalue()))
        box.assert_called_once_with(None, 'Vincula could not open.\nCode: ' + code,
                                    'Vincula', 0x00000010 | 0x00010000)

    def test_native_pin_failure_never_executes_and_is_visible(self):
        (self.root / 'outputs/Linux Dock/Linux Dock.exe').write_bytes(b'changed native binary')
        self.failure('native-GUI-pin-mismatch')

    def test_gui_catalog_and_foreground_controller_have_separate_release_pins(self):
        installed = self.support / 'desktop_app.py'
        installed.write_bytes(b'installed desktop controller')
        controller = self.root / 'agent/desktop_app.py'
        controller.write_bytes(b'updated Windows desktop controller')
        manifest_path = self.root / 'gui-manifest.json'
        manifest = json.loads(manifest_path.read_bytes())
        manifest['support_manifest']['files']['desktop_app.py'] = launcher.sha(installed)
        manifest['files']['agent/desktop_app.py'] = launcher.sha(controller)
        installed_nodes = self.support / 'nodes.py'
        installed_nodes.write_bytes(b'installed desktop catalog code')
        gui_nodes = self.root / 'agent/nodes.py'
        gui_nodes.write_bytes(b'updated GUI catalog code')
        manifest['support_manifest']['files']['nodes.py'] = launcher.sha(installed_nodes)
        manifest['files']['agent/nodes.py'] = launcher.sha(gui_nodes)
        installed_coordinator = self.support / 'desktop_coordinator.py'
        installed_coordinator.write_bytes(b'installed coordinator')
        gui_coordinator = self.root / 'agent/desktop_coordinator.py'
        gui_coordinator.write_bytes(b'updated GUI coordinator')
        manifest['support_manifest']['files']['desktop_coordinator.py'] = launcher.sha(installed_coordinator)
        manifest['files']['agent/desktop_coordinator.py'] = launcher.sha(gui_coordinator)
        manifest_path.write_text(json.dumps(manifest))
        released = self.base / launcher.sha(manifest_path)
        self.root.rename(released)
        with patch.object(launcher, 'root', released):
            with patch.object(launcher.subprocess, 'call', return_value=0) as call:
                self.assertEqual(0, launcher.run())
                call.assert_called_once()
            installed.write_bytes(b'changed installed controller')
            self.failure('desktop-support-integrity-failed')
            installed.write_bytes(b'installed desktop controller')
            with patch.object(launcher, '_is_windows', return_value=False), \
                    patch.object(launcher.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'(false,)')), \
                    patch.object(launcher.os, 'execve') as execve:
                launcher.main()
                self.assertEqual(str(self.support), execve.call_args.args[2]['VINCULA_DESKTOP_RUNTIME'])
            installed_nodes.write_bytes(b'changed installed catalog code')
            self.failure('desktop-support-integrity-failed')
            installed_nodes.write_bytes(b'installed desktop catalog code')
            (released / 'agent/desktop_app.py').write_bytes(b'changed Windows controller')
            self.failure('gui-file-integrity-failed')

    def test_every_existing_manifest_support_and_catalog_gate_remains(self):
        cases = [('release-pin-mismatch', self.root / 'gui-manifest.json', b'{}'),
                 ('gui-file-integrity-failed', self.root / 'launch.json', b'changed launch configuration'),
                 ('gui-file-integrity-failed', self.root / 'outputs/Linux Dock/LinuxDock.cs', b'changed'),
                 ('desktop-support-version-changed', self.support / 'support.json', b'{"bundle_sha256":"changed"}'),
                 ('desktop-support-integrity-failed', self.support / 'helper.py', b'changed'),
                 ('desktop-support-integrity-failed', self.root / 'agent/helper.py', b'changed'),
                 ('desktop-catalog-selection-changed', self.support / 'catalog.json', b'{"registry":"different"}')]
        for code, path, changed in cases:
            original = path.read_bytes()
            try:
                path.write_bytes(changed)
                with self.subTest(code=code, path=path.name):
                    self.failure(code)
            finally:
                path.write_bytes(original)

    def test_legacy_auto_connect_must_remain_disabled(self):
        for value in ((1, 4), (0, 1)):
            with self.subTest(value=value):
                self.registry.QueryValueEx.return_value = value
                self.failure('disable-legacy-AutoConnectInput-before-new-GUI')

    def test_pythonw_error_has_only_fixed_code_even_without_stdout(self):
        message = Mock()
        error = FileNotFoundError(2, 'secret authentication information', '/private/credential.key')
        with patch.object(launcher, 'main', side_effect=error), patch.object(sys, 'stdout', None), \
                patch.object(launcher, '_show_failure', message):
            self.assertEqual(2, launcher.run())
        message.assert_called_once_with('FileNotFoundError')
        self.assertNotIn('secret', str(message.call_args))
        self.assertNotIn('credential', str(message.call_args))

    def test_linux_ownership_check_and_exec_arguments_are_unchanged(self):
        self.windows.stop()
        with patch.object(launcher, '_is_windows', return_value=False), \
                patch.object(launcher.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, stdout=b'(false,)\n')) as query, \
                patch.object(launcher.os, 'execve') as execute, patch.object(launcher.subprocess, 'call') as native:
            launcher.main()
        query.assert_called_once_with(['/usr/bin/gdbus', 'call', '--session', '--dest', 'org.freedesktop.DBus',
                                      '--object-path', '/org/freedesktop/DBus', '--method',
                                      'org.freedesktop.DBus.NameHasOwner', 'local.windowsdock.Console'],
                                     capture_output=True, timeout=8)
        args = execute.call_args.args
        self.assertEqual((self.config['python'], [self.config['python'], '-s', '-B',
                                                 str(self.root / 'outputs/Windows Dock/windows-dock.py')]), args[:2])
        self.assertEqual(str(self.root), args[2]['VINCULA_RUNTIME'])
        native.assert_not_called()

    def test_installer_can_copy_script_unchanged_as_version_root_launch(self):
        target = self.root / 'launch.py'
        target.write_bytes(Path(launcher.__file__).read_bytes())
        spec = importlib.util.spec_from_file_location('fixture_copied_gui_launcher', target)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(self.root, module.root)
        self.assertEqual(Path(launcher.__file__).read_bytes(), target.read_bytes())


if __name__ == '__main__':
    unittest.main()
