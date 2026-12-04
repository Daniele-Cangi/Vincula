# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Package committed Core sources and a protected operator entrypoint; never install."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_core_release import build as build_release, producer_executable

SOURCE = Path('usr/lib/vincula-core/source')
WRAPPER = r'''#!/usr/bin/python3 -I
# Installed by the Vincula Core Debian package. Never run a user checkout as root.
import sys
sys.dont_write_bytecode = True
import argparse
from contextlib import redirect_stdout
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess

SOURCE = Path('/usr/lib/vincula-core/source')
PIN = __MANIFEST_PIN__
SUDO = Path('/usr/bin/sudo')
ENTRYPOINT = Path('/usr/bin/vincula-core')


def _protected(path):
    for component in reversed((path, *path.parents)):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('package-source-not-OS-protected')


def _digest(path):
    digest = sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _verified_source():
    manifest_path = SOURCE / '_release-manifest.json'
    _protected(manifest_path)
    raw = manifest_path.read_bytes()
    if len(raw) > 1024 * 1024 or sha256(raw).hexdigest() != PIN:
        raise ValueError('package-manifest-pin-mismatch')
    manifest = json.loads(raw)
    for name, entry in manifest['files'].items():
        path = SOURCE / name
        _protected(path)
        if _digest(path) != entry['sha256']:
            raise ValueError('package-payload-pin-mismatch')
    for cache in SOURCE.rglob('__pycache__'):
        _protected(cache)
        for path in cache.rglob('*'):
            _protected(path)
    return SOURCE


def _professional(arguments):
    parser = argparse.ArgumentParser(prog='vincula-core professional')
    if os.geteuid() == 0:
        parser.error('Run Professional association as the selected owner, without sudo.')
    if not arguments or arguments[0] not in ('options', 'pair', 'revoke', 'join-preview', 'pack-tickets',
                                            'configure-ticket-provider', 'collect-tickets'):
        parser.error('Select an owner-local Professional command.')
    try:
        source = _verified_source()
    except (OSError, ValueError):
        print(json.dumps({'state': 'failed', 'message': 'Verifica l’installazione locale del pacchetto Core.'}))
        return 1
    sys.path.insert(0, str(source / 'agent'))
    import professional_desktop
    return professional_desktop.main(arguments)


def _provision(prepare, profile):
    _protected(SUDO)
    _protected(ENTRYPOINT)
    owner = pwd.getpwuid(os.getuid()).pw_name
    with redirect_stdout(sys.stderr):
        prepared = prepare()
    if prepared != 0:
        return prepared
    installed = subprocess.run([str(SUDO), '-u', 'root', '--', str(ENTRYPOINT), 'install',
                                '--owner=' + owner, '--profile=' + profile, '--link-openssh', '--reload-openssh'])
    return installed.returncode if installed.returncode >= 0 else 128 - installed.returncode


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if arguments[:1] == ['professional']:
        return _professional(arguments[1:])
    parser = argparse.ArgumentParser(description='Prepare a Linux Core receiver or optional owner-local MCP controller.')
    parser.add_argument('action', choices=('provision', 'prepare', 'install', 'join', 'prepare-sdk', 'mcp-serve'))
    parser.add_argument('--catalog', type=Path)
    parser.add_argument('--profile', choices=('ask', 'full'))
    parser.add_argument('--owner')
    parser.add_argument('--python', type=Path)
    parser.add_argument('--worker-path')
    parser.add_argument('--discovery-node-id')
    parser.add_argument('--link-openssh', action='store_true')
    parser.add_argument('--reload-openssh', action='store_true')
    parser.add_argument('--discovery-python', type=Path)
    parser.add_argument('--discovery-state', type=Path)
    parser.add_argument('--host-key', type=Path)
    parser.add_argument('--ssh-port', type=int)
    args = parser.parse_args(argv)
    join_options = ('discovery_python', 'discovery_state', 'host_key', 'ssh_port')
    if args.action in ('provision', 'prepare', 'prepare-sdk', 'join') and os.geteuid() == 0:
        parser.error('Run this action as the selected owner, without sudo.')
    if args.action != 'join' and any(getattr(args, name) is not None for name in join_options):
        parser.error('Discovery and SSH listener options are for join only.')
    if args.action == 'join' and any(value is not None for value in (args.owner, args.profile,
            args.catalog, args.python, args.worker_path, args.discovery_node_id)):
        parser.error('Join uses the original owner installation and reads the Full association ticket from stdin.')
    if args.action == 'install' and (not args.owner or args.python is not None
            or args.worker_path is not None or args.discovery_node_id is not None):
        parser.error('Install requires --owner and --profile; prepare options cannot change the original intent.')
    if args.link_openssh and args.action != 'install':
        parser.error('OpenSSH configuration is part of the administrative installation.')
    if args.reload_openssh and (args.action != 'install' or not args.link_openssh):
        parser.error('OpenSSH reload requires install with --link-openssh.')
    if args.action in ('prepare', 'provision') and args.owner is not None:
        parser.error('Prepare and provision use the current worker owner; omit --owner.')
    if args.action in ('provision', 'prepare', 'install') and (args.profile is None or args.catalog is not None):
        parser.error('Receiver preparation/install requires --profile and does not accept --catalog.')
    if args.action in ('prepare-sdk', 'mcp-serve') and any(value is not None for value in (
            args.profile, args.owner, args.worker_path, args.discovery_node_id)):
        parser.error('SDK actions use only the existing owner catalog and optional Python.')
    if args.action == 'mcp-serve' and (args.catalog is not None or args.python is not None):
        parser.error('Serve uses original owner SDK choices.')
    try:
        source = _verified_source()
        sys.path.insert(0, str(source / 'agent'))
        if args.action == 'join':
            import receiver_bootstrap
            forwarded = ['join', '--installed']
            for name in join_options:
                value = getattr(args, name)
                if value is not None:
                    forwarded += ['--' + name.replace('_', '-') + '=' + str(value)]
            return receiver_bootstrap.main(forwarded)
        if args.action in ('prepare-sdk', 'mcp-serve'):
            import controller_sdk
            forwarded = [args.action, '--release-dir', str(source), '--manifest-sha256', PIN]
            for name in ('catalog', 'python'):
                value = getattr(args, name)
                if value is not None:
                    forwarded += ['--' + name, str(value)]
            return controller_sdk.main(forwarded)
        import linux_install
        owner_phase = args.action in ('prepare', 'provision')
        forwarded = ['prepare' if owner_phase else 'install', '--profile', args.profile, '--manifest-sha256', PIN]
        if owner_phase:
            forwarded += ['--release-dir', str(source)]
            for name in ('python', 'worker_path', 'discovery_node_id'):
                value = getattr(args, name)
                if value is not None:
                    forwarded += ['--' + name.replace('_', '-'), str(value)]
        else:
            forwarded += ['--owner', args.owner]
            if args.link_openssh:
                forwarded.append('--link-openssh')
            if args.reload_openssh:
                forwarded.append('--reload-openssh')
        if args.action == 'provision':
            return _provision(lambda: linux_install.main(forwarded), args.profile)
        return linux_install.main(forwarded)
    except (OSError, ValueError, KeyError, TypeError, ImportError):
        print(json.dumps({'ok': False, 'ready': False, 'error': 'package-validation-or-runtime-unavailable'}),
              file=sys.stderr if args.action == 'mcp-serve' else sys.stdout)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
'''


def package_identity(name, version):
    if (not isinstance(name, str) or not 2 <= len(name) <= 128
            or re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', name) is None):
        raise ValueError('Use a bounded Debian package name.')
    if not isinstance(version, str) or not 1 <= len(version) <= 128:
        raise ValueError('Use a bounded Debian version.')
    upstream = version
    if ':' in upstream:
        epoch, upstream = upstream.split(':', 1)
        if not epoch.isascii() or not epoch.isdecimal():
            raise ValueError('A Debian epoch must contain ASCII digits.')
    if '-' in upstream:
        upstream, revision = upstream.rsplit('-', 1)
        if re.fullmatch(r'[A-Za-z0-9+.~]+', revision) is None:
            raise ValueError('Use a valid Debian revision.')
    if re.fullmatch(r'\d[A-Za-z0-9.+:~\-]*', upstream, flags=re.ASCII) is None:
        raise ValueError('Use a valid Debian upstream version beginning with a digit.')


def artifact_path(destination):
    destination = Path(destination)
    if (not destination.is_absolute() or '..' in destination.parts
            or destination.suffix != '.deb' or any(ord(char) < 32 or ord(char) == 127 for char in str(destination))
            or destination.parent.resolve(strict=True) != destination.parent):
        raise ValueError('Use an absolute canonical .deb destination with an existing parent.')
    if os.path.lexists(destination):
        raise ValueError('Package destination already exists.')
    return destination


def packaging_environment(repository):
    """Qualify transitive producer tools without inheriting their option hooks."""
    repository = Path(repository).resolve(strict=True)
    current = Path.cwd().resolve()
    directories = []
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        try:
            actual = directory.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if (not actual.is_dir() or actual.is_relative_to(repository)
                or actual == current or str(actual) in directories):
            continue
        directories.append(str(actual))
    if not directories:
        raise FileNotFoundError('Package helper tools require an absolute PATH outside the source repository/current directory.')
    environment = {'PATH': os.pathsep.join(directories), 'LANG': 'C', 'LC_ALL': 'C'}
    # dpkg-deb documents this reproducible-build input. Other inherited options
    # (including TAR_OPTIONS, DPKG_*, loader and compressor hooks) are omitted.
    epoch = os.environ.get('SOURCE_DATE_EPOCH')
    if epoch is not None:
        if re.fullmatch(r'\d{1,19}', epoch, flags=re.ASCII) is None or int(epoch) > 2 ** 63 - 1:
            raise ValueError('SOURCE_DATE_EPOCH must be bounded ASCII epoch seconds.')
        environment['SOURCE_DATE_EPOCH'] = epoch
    return environment


def build(repository, revision, destination, *, version, name='vincula-core'):
    package_identity(name, version)
    destination = artifact_path(destination)
    dpkg = str(producer_executable(repository, 'dpkg-deb'))
    environment = packaging_environment(repository)
    with TemporaryDirectory(prefix='.vincula-deb-', dir=destination.parent) as temp:
        folder = Path(temp)
        environment.update(HOME=str(folder), TMPDIR=str(folder))
        stage = folder / 'package'
        (stage / SOURCE).parent.mkdir(parents=True)
        release = build_release(repository, revision, stage / SOURCE)
        source = stage / SOURCE
        if not (source / 'agent/linux_install.py').is_file():
            raise ValueError('The selected commit lacks the Linux installation entrypoint.')
        if any('__pycache__' in path.parts or path.suffix in ('.pyc', '.pyo') for path in source.rglob('*')):
            raise ValueError('A package cannot contain Python caches.')
        executable = stage / 'usr/bin/vincula-core'
        executable.parent.mkdir(parents=True)
        executable.write_text(WRAPPER.replace('__MANIFEST_PIN__', repr(release['artifact_sha256'])), encoding='utf-8')
        control = stage / 'DEBIAN/control'
        control.parent.mkdir()
        control.write_text(f'Package: {name}\nVersion: {version}\nArchitecture: all\n'
                           'Maintainer: Vincula contributors <noreply@github.com>\n'
                           'Depends: python3 (>= 3.10), systemd\nRecommends: python3-venv, python3-cryptography\n'
                           'Section: admin\nPriority: optional\n'
                           'Description: Vincula Core receiver preparation and local service installer\n', encoding='utf-8')
        stage.chmod(0o755)
        for path in stage.rglob('*'):
            path.chmod(0o755 if path.is_dir() or path == executable else 0o644)
        candidate = folder / 'package.deb'
        subprocess.run([dpkg, '--build', '--root-owner-group', str(stage), str(candidate)],
                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=120,
                       env=environment)
        # Already imported by the shared release builder; preserve no-replace semantics.
        from transfer_storage import publish_new
        publish_new(candidate, destination)
    return {**release, 'release': '/usr/lib/vincula-core/source', 'package': str(destination),
            'package_name': name, 'package_version': version,
            'package_sha256': sha256(destination.read_bytes()).hexdigest(),
            'installed': False, 'service_installed': False, 'ready': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--revision', default='HEAD')
    parser.add_argument('--destination', required=True, type=Path)
    parser.add_argument('--version', required=True)
    parser.add_argument('--name', default='vincula-core')
    args = parser.parse_args()
    print(json.dumps(build(args.repository, args.revision, args.destination, version=args.version, name=args.name)))


if __name__ == '__main__':
    main()
