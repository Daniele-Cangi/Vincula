# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Per-user GUI launcher, copied unchanged to a verified VersionRoot/launch.py.

No SSH bootstrap, policy writes, sharing auto-start or process termination.
Windows delegates duplicate activation to the verified native application's Main.
"""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent
OPERATOR_CODES = frozenset({
    'release-pin-mismatch', 'gui-file-integrity-failed',
    'desktop-support-version-changed', 'desktop-support-integrity-failed',
    'desktop-catalog-selection-changed', 'disable-legacy-AutoConnectInput-before-new-GUI',
    'native-GUI-pin-mismatch', 'close-existing-Windows-Dock-before-launch',
})


class LaunchFailure(RuntimeError):
    """One fixed operator code, never a path or a raw exception diagnostic."""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def need(value, code):
    if not value:
        raise LaunchFailure(code)


def _is_windows():
    return os.name == 'nt'


def main():
    manifest = json.loads((root / 'gui-manifest.json').read_bytes())
    need(sha(root / 'gui-manifest.json') == root.name, 'release-pin-mismatch')
    for name, pin in manifest['files'].items():
        need(sha(root / name) == pin, 'gui-file-integrity-failed')
    config = json.loads((root / 'launch.json').read_bytes())
    support = Path(config['desktop_root'])
    installed = json.loads((support / 'support.json').read_bytes())
    need(installed['bundle_sha256'] == manifest['support_sha256'], 'desktop-support-version-changed')
    windows = _is_windows()
    for name, pin in manifest['support_manifest']['files'].items():
        # The GUI has independent pins for its catalog and foreground controller.
        # Their desktop dependencies still come from the verified support bundle.
        gui_pin = manifest['files'].get('agent/' + name, pin) if name in {'nodes.py', 'desktop_app.py', 'desktop_coordinator.py'} else pin
        need(sha(support / name) == pin and sha(root / 'agent' / name) == gui_pin,
             'desktop-support-integrity-failed')
    need(json.loads((support / 'catalog.json').read_bytes())['registry'] == config['registry'],
         'desktop-catalog-selection-changed')
    env = dict(os.environ, VINCULA_RUNTIME=str(root), VINCULA_DESKTOP_RUNTIME=str(support),
               VINCULA_PYTHON=config['python'],
               VINCULA_NODE_REGISTRY=config['registry'], PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1')
    if config.get('discovery_python'):
        env.setdefault('VINCULA_DISCOVERY_PYTHON', config['discovery_python'])
    if windows:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Vincula\Linux Dock') as key:
            value, kind = winreg.QueryValueEx(key, 'AutoConnectInput')
        need(value == 0 and kind == winreg.REG_DWORD, 'disable-legacy-AutoConnectInput-before-new-GUI')
        exe = root / 'outputs/Linux Dock/Linux Dock.exe'
        need(sha(exe) == manifest['native_exe_sha256'], 'native-GUI-pin-mismatch')
        return subprocess.call([str(exe)], cwd=exe.parent, env=env)
    # Keep the existing Linux DBus ownership check and launch behavior unchanged.
    result = subprocess.run(['/usr/bin/gdbus', 'call', '--session', '--dest', 'org.freedesktop.DBus',
                             '--object-path', '/org/freedesktop/DBus', '--method',
                             'org.freedesktop.DBus.NameHasOwner', 'local.windowsdock.Console'],
                            capture_output=True, timeout=8)
    need(result.returncode == 0 and b'false' in result.stdout, 'close-existing-Windows-Dock-before-launch')
    script = root / 'outputs/Windows Dock/windows-dock.py'
    os.execve(config['python'], [config['python'], '-s', '-B', str(script)], env)


def _failure_code(error):
    if isinstance(error, LaunchFailure) and str(error) in OPERATOR_CODES:
        return str(error)
    if isinstance(error, FileNotFoundError):
        return 'FileNotFoundError'
    if isinstance(error, PermissionError):
        return 'PermissionError'
    if isinstance(error, (ValueError, KeyError, TypeError)):
        return 'gui-launch-invalid-data'
    return 'gui-launch-unavailable'


def _show_failure(code):
    user = ctypes.WinDLL('user32', use_last_error=True)
    user.MessageBoxW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    user.MessageBoxW.restype = ctypes.c_int
    user.MessageBoxW(None, 'Vincula could not open.\nCode: ' + code,
                     'Vincula', 0x00000010 | 0x00010000)  # ERROR | SETFOREGROUND


def run():
    try:
        return main()
    except Exception as error:
        code = _failure_code(error)
        try:
            print(json.dumps({'gui_launch_failed': code}), flush=True)
        except (OSError, ValueError, AttributeError):
            pass  # pythonw may not have a usable stdout; the error must stay visible.
        if _is_windows():
            try:
                _show_failure(code)
            except (OSError, AttributeError):
                pass  # Preserve the fixed JSON/error exit if the window station is unavailable.
        return 2


if __name__ == '__main__':
    raise SystemExit(run())
