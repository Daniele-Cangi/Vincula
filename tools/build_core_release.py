# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build a Core source release from committed Git objects, never working files."""

import argparse
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


OBJECT_ID = re.compile(r'[0-9a-f]{40}')


def producer_executable(repository, program):
    """Resolve the two package-production tools outside the input repository.

    PATH outside the selected source repository is operator configuration;
    programs placed in the repository cannot become a release/package tool.
    """
    if program not in ('git', 'dpkg-deb'):
        raise ValueError('Unsupported package-production tool.')
    repository = Path(repository).resolve(strict=True)
    current = Path.cwd().resolve()
    name = program + '.exe' if os.name == 'nt' else program
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        candidate = directory / name
        try:
            actual = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if actual.parent == current or actual.is_relative_to(repository):
            continue
        if actual.is_file() and os.access(actual, os.X_OK):
            return actual
    raise FileNotFoundError('The production tool is unavailable in an absolute PATH directory outside the source repository/current directory.')


def git_executable(repository):
    return producer_executable(repository, 'git')


def git(repository, operation, value):
    repository = Path(repository).resolve(strict=True)
    if not repository.is_dir():
        raise ValueError('Select a local repository directory.')
    if operation == 'resolve':
        if not isinstance(value, str) or not value or not value.isprintable() or value.startswith('-'):
            raise ValueError('Select a Git revision, not a command option.')
        argv = ['git', '-C', str(repository), 'rev-parse', '--verify', '--end-of-options', value + '^{commit}']
    elif operation in ('tree', 'professional-tree', 'blob'):
        if not isinstance(value, str) or OBJECT_ID.fullmatch(value) is None:
            raise ValueError('Git object identifiers must be complete SHA-1 hex strings.')
        if operation in ('tree', 'professional-tree'):
            paths = ['agent', 'LICENSE', 'LICENSES', 'outputs/Windows Dock/windows_ssh.py'] if operation == 'tree' else [
                'outputs', 'tools/professional_mobile_bundle.py', 'docs/professional-mobile-package.md']
            argv = ['git', '-C', str(repository), 'ls-tree', '-rz', '--full-tree', value, '--', *paths]
        else:
            argv = ['git', '-C', str(repository), 'cat-file', 'blob', value]
    else:
        raise ValueError('Unsupported release-builder Git operation.')
    argv[0] = str(git_executable(repository))
    environment = dict(os.environ, GIT_NO_REPLACE_OBJECTS='1')
    return subprocess.check_output(argv, stderr=subprocess.PIPE, env=environment)


def selected_entry(name):
    path = Path(name)
    return name == 'outputs/Windows Dock/windows_ssh.py' or name.startswith('LICENSE') or name.startswith('agent/') and (
        path.suffix == '.py' and not path.name.startswith('test_') or
        path.name.startswith('requirements') and path.suffix == '.txt')


def regular_entries(listing, selected=lambda name: True):
    entries = []
    for row in filter(None, listing.split(b'\0')):
        metadata, raw_name = row.split(b'\t', 1)
        mode, kind, object_id = metadata.decode('ascii').split()
        name = raw_name.decode('utf-8')
        if not selected(name):
            continue
        path = Path(name)
        if kind != 'blob' or mode not in ('100644', '100755') or '..' in path.parts or path.is_absolute():
            raise ValueError('Core release contains a nonregular or unsafe entry.')
        entries.append((name, object_id))
    return entries


def release_entries(repository, commit):
    entries = regular_entries(git(repository, 'tree', commit), selected_entry)
    if not any(name == 'agent/jobs.py' for name, _ in entries):
        raise ValueError('The selected revision has no Core runtime.')
    return entries


def manifest_bytes(commit, files):
    return json.dumps({'source_commit': commit, 'files': files}, indent=2).encode()


def build(repository, revision, destination):
    repository = Path(repository).resolve(strict=True)
    commit = git(repository, 'resolve', revision).decode().strip()
    destination = Path(destination).absolute()
    if os.path.lexists(destination):
        raise ValueError('Release destination already exists.')
    parent = destination.parent.resolve(strict=True)
    if destination.parent != parent:
        raise ValueError('Release destination parent must be canonical.')
    entries = release_entries(repository, commit)
    stage = Path(tempfile.mkdtemp(prefix='.core-release-', dir=parent))
    try:
        files = {}
        for name, object_id in entries:
            raw = git(repository, 'blob', object_id)
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            files[name] = {'sha256': sha256(raw).hexdigest(), 'bytes': len(raw)}
        raw = manifest_bytes(commit, files)
        (stage / '_release-manifest.json').write_bytes(raw)
        # Reuse the cross-platform atomic directory publication primitive.
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'agent'))
        from transfer_storage import publish_new
        from professional import verify_runtime_artifact
        verify_runtime_artifact(stage, sha256(raw).hexdigest())
        publish_new(stage, destination)
        return {'source_commit': commit, 'release': str(destination), 'files': len(files),
                'artifact_sha256': sha256(raw).hexdigest(),
                'service_manifest_sha256': sha256(raw).hexdigest(),
                'installed': False}
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--revision', default='HEAD')
    parser.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.repository, args.revision, args.destination)))


if __name__ == '__main__':
    main()
