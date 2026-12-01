# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build a Core source release from committed Git objects, never working files."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def git(repository, *args):
    environment = dict(os.environ, GIT_NO_REPLACE_OBJECTS='1')
    return subprocess.check_output(['git', '-C', str(repository), *args], stderr=subprocess.PIPE, env=environment)


def build(repository, revision, destination):
    repository = Path(repository).resolve(strict=True)
    commit = git(repository, 'rev-parse', '--verify', '--end-of-options', revision + '^{commit}').decode().strip()
    destination = Path(destination).absolute()
    if os.path.lexists(destination):
        raise ValueError('Release destination already exists.')
    parent = destination.parent.resolve(strict=True)
    if destination.parent != parent:
        raise ValueError('Release destination parent must be canonical.')
    listing = git(repository, 'ls-tree', '-rz', '--full-tree', commit, '--', 'agent', 'LICENSE', 'LICENSES')
    entries = []
    for row in listing.split(b'\0'):
        if not row:
            continue
        metadata, raw_name = row.split(b'\t', 1)
        mode, kind, object_id = metadata.decode('ascii').split()
        name = raw_name.decode('utf-8')
        path = Path(name)
        selected = (name.startswith('LICENSE') or name.startswith('agent/') and
                    (path.suffix == '.py' and not path.name.startswith('test_') or
                     path.name.startswith('requirements') and path.suffix == '.txt'))
        if not selected:
            continue
        if kind != 'blob' or mode not in ('100644', '100755') or '..' in path.parts or path.is_absolute():
            raise ValueError('Core release contains a nonregular or unsafe entry.')
        entries.append((name, object_id))
    if not any(name == 'agent/jobs.py' for name, _ in entries):
        raise ValueError('The selected revision has no Core runtime.')
    stage = Path(tempfile.mkdtemp(prefix='.core-release-', dir=parent))
    try:
        files = {}
        for name, object_id in entries:
            raw = git(repository, 'cat-file', 'blob', object_id)
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            files[name] = {'sha256': sha256(raw).hexdigest(), 'bytes': len(raw)}
        manifest = {'source_commit': commit, 'files': files}
        raw = json.dumps(manifest, indent=2).encode()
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
