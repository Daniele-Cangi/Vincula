# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compose fresh owner-local preparation and the existing Linux receiver service.

This operator entrypoint does not elevate itself, authorize Discovery receipts,
configure SSH, or install dependencies. A trusted OS launcher composes prepare
as the selected owner and install under one separately authorized elevation.
"""

import argparse
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import UUID, uuid4

if sys.platform.startswith('linux'):
    import fcntl
    import pwd
else:
    fcntl = pwd = None

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_service
import openssh_install
import professional
import transfer_storage as STORE

FORMAT = 'vincula-linux-install'
INTENT = 'intent.json'
MANIFEST = professional.MANIFEST_NAME
AGENT_PREFIX = 'agent/'
DATABASE_NAME = 'jobs.sqlite3'
PREPARED_NAME = 'prepared.json'
REQUIRED = {*core_service.HELPERS, 'local_setup.py', 'node_owner.py', 'node_access.py', 'nodes.py', 'desktop_layout.py'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def absolute_path(value):
    text = os.fspath(value)
    require(isinstance(text, str) and text and all(ord(char) >= 32 and ord(char) != 127 for char in text),
            'Local installation paths must be text without controls.')
    path = Path(text)
    require(path.is_absolute() and '..' not in path.parts, 'Local installation paths must be absolute and canonical.')
    return path


def owner_python(value):
    path = absolute_path(value)  # Keep a venv interpreter's original symlink.
    require(path.is_file() and os.access(path, os.X_OK), 'The owner Python interpreter must be an executable file.')
    return path


def paths(account):
    home = absolute_path(account.pw_dir)
    require(home.is_absolute() and home.resolve() == home, 'The owner home must be an absolute unredirected directory.')
    return home / '.local/share/vincula-install', home / '.local/share/vincula-jobs', home / '.config/vincula/nodes.json'


def private_read(path, account):
    STORE._directory(path.parent)
    with STORE._open(path) as stream:
        info = os.fstat(stream.fileno())
        require(info.st_uid == account.pw_uid and not info.st_mode & 0o077 and info.st_nlink == 1,
                'Installation records must be owner-private and singly linked.')
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, 'Installation records must be bounded.')
    return json.loads(raw)


def publish_record(path, value):
    raw = canonical(value)
    if os.path.lexists(path):
        with STORE._open(path, private=True) as stream:
            require(stream.read(len(raw) + 1) == raw, 'An original installation record differs.')
        return
    stage = path.with_name('.record-' + uuid4().hex)
    try:
        with STORE._open(stage, create=True, write=True, private=True) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        STORE.publish_new(stage, path)
        STORE._sync_directory(path.parent)
    finally:
        stage.unlink(missing_ok=True)


def release_manifest(directory, pin):
    require(isinstance(pin, str) and professional.DIGEST.fullmatch(pin), 'Use the operator-approved raw manifest SHA256.')
    require(directory.is_absolute() and directory.resolve(strict=True) == directory,
            'The selected release directory must not be redirected.')
    professional.verify_runtime_artifact(directory, pin)
    raw = professional._manifest_bytes(directory)
    require(sha256(raw).hexdigest() == pin, 'The parsed manifest differs from the operator-approved pin.')
    manifest = json.loads(raw, object_pairs_hook=professional._unique_manifest_keys)
    require(isinstance(manifest.get('source_commit'), str)
            and re.fullmatch(r'[0-9a-f]{40}', manifest['source_commit']), 'A full source commit is required.')
    require({AGENT_PREFIX + name for name in REQUIRED} <= manifest['files'].keys(), 'The release lacks required local setup modules or receiver helpers.')
    return manifest


def owner_request(account, source, pin, profile, python, worker_path, discovery_node_id):
    require(type(profile) is str and profile in ('ask', 'full'), 'Choose Ask or Full explicitly.')
    source = absolute_path(source)
    require(source.resolve() == source, 'Use an unredirected absolute release directory.')
    python = owner_python(python)
    if discovery_node_id is not None:
        require(type(discovery_node_id) is str and str(UUID(discovery_node_id)) == discovery_node_id,
                'Use a canonical Discovery UUID as optional correlation metadata.')
    return {'owner': account.pw_name, 'uid': account.pw_uid, 'home': account.pw_dir,
            'source': str(source), 'artifact_sha256': pin, 'profile': profile, 'python': str(python),
            'worker_path': core_service.valid_worker_path(worker_path), 'discovery_node_id': discovery_node_id}


def service_markers(home):
    home = Path(home)
    return [Path('/etc/systemd/system') / core_service.UNIT,
            *(home / '.config/systemd/user' / name for name in (core_service.UNIT, core_service.OLD_UNIT))]


def fresh_intent(directory, root, catalog, request):
    if os.path.lexists(directory):
        value = private_read(directory / INTENT, pwd.getpwuid(os.getuid()))
        require(value.get('format') == FORMAT and value.get('version') == 1 and value.get('request') == request,
                'The original installation choices differ; this is not an updater.')
        return value
    require(not os.path.lexists(root) and not os.path.lexists(catalog), 'Fresh installation refuses an existing runtime or catalog.')
    require(not any(os.path.lexists(marker) for marker in service_markers(request['home'])),
            'An existing worker service needs its own installation workflow.')
    require(not Path(request['source']).is_relative_to(directory), 'Source and installation storage must be separate.')
    STORE._directory(directory.parent, create=True)
    with TemporaryDirectory(prefix='.vincula-install-intent-', dir=directory.parent) as temp:
        stage = Path(temp)
        value = {'format': FORMAT, 'version': 1, 'operation_id': str(uuid4()), 'request': request}
        publish_record(stage / INTENT, value)
        try:
            STORE.publish_new(stage, directory)
        except FileExistsError:
            return fresh_intent(directory, root, catalog, request)
    STORE._sync_directory(directory.parent)
    return value


@contextmanager
def preparation_lock(directory):
    lock = directory / 'prepare.lock'
    try:
        with STORE._open(lock, create=True, write=True, private=True) as stream:
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        pass
    with STORE._open(lock, write=True, private=True) as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def copy_release(source, target, manifest, pin, directory):
    if os.path.lexists(target):
        STORE._directory(target, private=True)
        release_manifest(target, pin)
        return
    stage = directory / ('.release-stage-' + uuid4().hex)
    STORE._make_directory(stage)
    try:
        for name in (*manifest['files'], MANIFEST):
            destination = stage / name
            STORE._directory(destination.parent, create=True, private=True)
            with STORE._open(source / name) as incoming, STORE._open(destination, create=True, write=True, private=True) as outgoing:
                shutil.copyfileobj(incoming, outgoing, 1024 * 1024)
                outgoing.flush()
                os.fsync(outgoing.fileno())
        release_manifest(stage, pin)
        try:
            STORE.publish_new(stage, target)
        except FileExistsError:
            STORE._directory(target, private=True)
            release_manifest(target, pin)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    STORE._sync_directory(directory)


def owner_prepare(release, root, catalog, request):
    profile = request['profile']
    require(type(profile) is str and profile in ('ask', 'full'), 'Choose Ask or Full explicitly.')
    python = owner_python(request['python'])
    script = absolute_path(release) / 'agent/local_setup.py'
    require(script.is_file(), 'The verified owner setup entrypoint is unavailable.')
    root, catalog = absolute_path(root), absolute_path(catalog)
    environment = {'HOME': request['home'], 'USER': request['owner'], 'LOGNAME': request['owner'],
                   'PATH': request['worker_path'], 'LANG': 'C.UTF-8'}
    result = subprocess.run([str(python), '-I', '-B', str(script),
        '--profile=' + profile, '--state-root=' + str(root), '--catalog=' + str(catalog)],
        env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=120, check=True)
    require(len(result.stdout) <= 1024 * 1024, 'Owner preparation output exceeds its supported size.')
    prepared = json.loads(result.stdout)
    require(prepared.get('ok') is True and prepared.get('state') == 'configured'
            and prepared.get('profile') == request['profile'] and prepared.get('helpers_prepared') == 27,
            'Owner preparation was not confirmed.')
    for field in ('node_id', 'state_id', 'operation_id'):
        require(str(UUID(prepared[field])) == prepared[field], 'Owner preparation returned an invalid identity.')
    return {field: prepared[field] for field in ('node_id', 'state_id', 'operation_id')}


def identity(path, account, directory=False):
    info = path.lstat()
    require(info.st_uid == account.pw_uid and not info.st_mode & 0o077
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
            'The original private runtime identity is not available.')
    return {'dev': str(info.st_dev), 'ino': str(info.st_ino)}


def observe_prepared_identity(record, root, catalog, profile, account):
    require(type(record) is dict and set(record) == {'core', 'root', 'database'}, 'Invalid original preparation receipt.')
    core = record['core']
    require(type(core) is dict and set(core) == {'node_id', 'state_id', 'operation_id'}, 'Invalid original Core identities.')
    for value in core.values():
        require(type(value) is str and str(UUID(value)) == value, 'Invalid original Core UUID.')
    require(identity(root, account, True) == record['root']
            and identity(root / DATABASE_NAME, account) == record['database'], 'The original runtime was replaced.')
    require(private_read(catalog, account)['local'] == core['node_id'], 'The original local Core identity changed.')
    with closing(sqlite3.connect((root / DATABASE_NAME).as_uri() + '?mode=ro', uri=True, timeout=3)) as database:
        database.execute('PRAGMA query_only=ON')
        database.execute('BEGIN')
        require(database.execute('SELECT state_id FROM resource_identity WHERE id=1').fetchone()[0] == core['state_id']
                and database.execute('SELECT mode FROM policy').fetchone()[0] == profile
                and database.execute('SELECT enabled FROM direct_execution_policy WHERE id=1').fetchone()[0] == 1,
                'The original Core identity or owner choices changed.')
    return core


def verify_prepared_helpers(root, manifest):
    for name in core_service.HELPERS:
        with STORE._open(root / name) as stream:
            require(sha256(stream.read(1024 * 1024 + 1)).hexdigest() == manifest['files'][AGENT_PREFIX + name]['sha256'],
                    'An installed Core helper differs from the verified release.')


def observe_prepared(record, root, catalog, release, request, account):
    core = observe_prepared_identity(record, root, catalog, request['profile'], account)
    verify_prepared_helpers(root, release_manifest(release, request['artifact_sha256']))
    return core


def original_owner_plan(setup, journal, child, root, catalog, request, account):
    saved = private_read(journal / 'owner-plan.json', account)
    planned, body = saved['planned'], saved['planned']['plan']
    require(body.get('format') == setup.node_access.FORMAT and body.get('version') == 1
            and planned.get('plan_sha256') == sha256(canonical(body)).hexdigest(),
            'The original owner access plan is invalid.')
    for field in ('node_id', 'state_id', 'operation_id'):
        require(body[field] == child[field], 'The owner plan belongs to a different original setup.')
    require(body['root']['path'] == str(root) and body['database']['path'] == str(root / DATABASE_NAME)
            and body['catalog']['path'] == str(catalog), 'The owner plan paths differ from this setup.')
    receipt = private_read(journal / PREPARED_NAME, account)
    require(all({key: body[name]['object'][key] for key in ('dev', 'ino')} == receipt[name]
                for name in ('root', 'database')), 'The owner plan has different original runtime identities.')
    require(body['requested'] == {'profile': request['profile'], 'native_enabled': True, 'authorized_roots': [],
                                  'large_file': False, 'copy_metadata': False, 'endpoint_binding': False},
            'The owner plan has different original choices.')
    expected = setup._postimage(body)
    require(saved['postimage'] == expected, 'The saved owner target differs from the original plan.')
    return body, expected


def recover_owner(release, root, catalog, request, account):
    """Reconcile a lost child acknowledgement from original durable evidence.

    Called only by the owner phase. Root install never imports this dependency
    or any module from the owner-writable release.
    """
    require(os.getuid() == account.pw_uid, 'Recovery must run as the original owner.')
    journal = root.parent / ('.' + root.name + '.local-setup')
    if not root.exists() or not all((journal / name).is_file() for name in (INTENT, PREPARED_NAME, 'owner-plan.json')):
        return None  # The original child has not reached a complete owner plan.
    import local_setup as setup
    manifest = release_manifest(release, request['artifact_sha256'])
    source = {'path': str(release / 'agent'),
              'files': {name: manifest['files'][AGENT_PREFIX + name]['sha256'] for name in REQUIRED}}
    choices = {'root': str(root), 'catalog': str(catalog), 'profile': request['profile'], 'label': None,
               'authorized_roots': [], 'file_access': False, 'copy_metadata': False, 'endpoint_binding': False}
    child = setup._load_intent(journal, choices, source)
    setup._verify_prepared(root, private_read(journal / PREPARED_NAME, account), child)
    body, expected = original_owner_plan(setup, journal, child, root, catalog, request, account)
    runtime = setup.node_owner.runtime_for(root)
    with setup.node_access._database(root / DATABASE_NAME, write=False) as database:
        observed, _ = setup.node_access._before(runtime, database)
    document = private_read(catalog, account)
    require(document['local'] == child['node_id'], 'The original child catalog identity changed.')
    if observed == expected:
        return {field: child[field] for field in ('node_id', 'state_id', 'operation_id')}
    require(observed == body['before'], 'Owner configuration is neither its original preimage nor complete target.')
    require(document == setup._catalog_document(child), 'An incomplete owner setup has a changed catalog.')
    return None  # An exact original preimage still uses the child's CAS apply.


def result(intent, prepared, release, service=None):
    request = intent['request']
    state = 'prepared'
    if service is not None:
        state = 'service_configured' if service.get('worker_running') else 'service_incomplete'
    return {'ok': service is None or service.get('applied') is True or service.get('already_configured') is True,
            'state': state,
            'operation_id': intent['operation_id'], 'core': prepared,
            'discovery_node_id': request['discovery_node_id'], 'discovery_authorization': 'not_verified_by_installer',
            'artifact_sha256': request['artifact_sha256'], 'service_manifest_sha256': intent['service_manifest_sha256'],
            'profile': request['profile'], 'release': str(release), 'helpers_prepared': 27,
            'prepared': True, 'service_installed': bool(service and service.get('worker_running')),
            'worker_ready': bool(service and service.get('worker_running')), 'ssh_ready': False,
            'execution_verified': False, 'headless_verified': False, 'ready': False, 'service': service}


def prepare(release_directory, approved_sha256, profile, *, python=None, worker_path=None,
            discovery_node_id=None, _account=None, _fault=lambda _phase: None):
    """Owner-only phase; publish verified code then prepare from its final path."""
    core_service.linux_only()
    account = _account or pwd.getpwuid(os.getuid())
    require(os.getuid() == account.pw_uid, 'Run prepare as the selected owner, without elevation.')
    directory, root, catalog = paths(account)
    request = owner_request(account, release_directory, approved_sha256, profile, python or sys.executable,
                            os.environ.get('PATH', '') if worker_path is None else worker_path, discovery_node_id)
    source = Path(request['source'])
    manifest = release_manifest(source, approved_sha256)  # Before any installation effects.
    intent = fresh_intent(directory, root, catalog, request)
    service_pin = sha256(json.dumps(manifest, indent=2).encode()).hexdigest()
    with preparation_lock(directory):
        # Pin both contracts without changing the bytes approved by Discovery/the operator.
        pin_record = directory / 'manifest-pins.json'
        publish_record(pin_record, {'artifact_sha256': approved_sha256, 'service_manifest_sha256': service_pin})
        intent = {**intent, 'service_manifest_sha256': service_pin}
        release = directory / ('release-' + approved_sha256)
        copy_release(source, release, manifest, approved_sha256, directory)
        _fault('release_published')
        record_path = directory / PREPARED_NAME
        if not os.path.lexists(record_path):
            prepared = recover_owner(release, root, catalog, request, account)
            if prepared is None:
                prepared = owner_prepare(release, root, catalog, request)
            _fault('owner_prepared')
            publish_record(record_path, {'core': prepared, 'root': identity(root, account, True),
                                        'database': identity(root / DATABASE_NAME, account)})
        prepared = observe_prepared(private_read(record_path, account), root, catalog, release, request, account)
        _fault('prepared_recorded')
        return result(intent, prepared, release)


def trusted_operator():
    # This check is an additional precondition, not a way to make running an
    # untrusted Python entrypoint as root safe. Packaging must protect it first.
    for module in (sys.modules[__name__], core_service, openssh_install, professional, STORE,
                   professional.local_process):
        core_service.root_owned(Path(module.__file__).absolute())
    core_service.root_caches(Path(__file__).parent)


def install(owner, approved_sha256, profile, *, link_openssh=False, reload_openssh=False, _account=None,
            _service_factory=core_service.Installer, _openssh_factory=openssh_install.Installer):
    """Elevated phase for a trusted OS launcher; never imports owner release code."""
    core_service.linux_only()
    require(os.geteuid() == 0, 'Install requires one explicit local root authorization; no elevation is attempted.')
    require(not reload_openssh or link_openssh, 'OpenSSH reload requires the managed key file setup.')
    trusted_operator()
    account = _account or pwd.getpwnam(owner)
    require(account.pw_name == owner, 'Owner account mismatch.')
    directory, root, catalog = paths(account)
    intent = private_read(directory / INTENT, account)
    request = intent['request']
    require(intent.get('format') == FORMAT and intent.get('version') == 1
            and request['owner'] == owner and request['uid'] == account.pw_uid and request['home'] == account.pw_dir
            and request['profile'] == profile and profile in ('ask', 'full')
            and request['artifact_sha256'] == approved_sha256,
            'The operator choices differ from the original owner preparation.')
    release = directory / ('release-' + approved_sha256)
    manifest = release_manifest(release, approved_sha256)
    pins = private_read(directory / 'manifest-pins.json', account)
    service_pin = sha256(json.dumps(manifest, indent=2).encode()).hexdigest()
    require(pins == {'artifact_sha256': approved_sha256, 'service_manifest_sha256': service_pin}, 'Original manifest pins changed.')
    prepared = observe_prepared(private_read(directory / PREPARED_NAME, account), root, catalog, release, request, account)
    settings = core_service.Settings(owner, release, service_pin, profile, 'enable', Path(request['python']),
                                     worker_path=core_service.valid_worker_path(request['worker_path']))
    ssh = None
    if link_openssh:
        require(account.pw_uid != 0, 'OpenSSH enrollment requires a non-root worker owner.')
        ssh = _openssh_factory(owner, root / 'core-authorized-keys')
        ssh.plan()
    service = _service_factory(settings).install()
    response = result({**intent, 'service_manifest_sha256': service_pin}, prepared, release, service)
    if ssh is not None and response['ok'] and response['worker_ready']:
        try:
            response['ssh_configuration'] = ssh.install(reload_listener=reload_openssh)
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
            response.update(ok=False, state='ssh_configuration_incomplete',
                            ssh_configuration={'configured': False, 'error': type(error).__name__})
    return response


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'install'))
    parser.add_argument('--profile', required=True, choices=('ask', 'full'))
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--release-dir', type=Path)
    parser.add_argument('--owner')
    parser.add_argument('--python', type=Path)
    parser.add_argument('--worker-path')
    parser.add_argument('--discovery-node-id')
    parser.add_argument('--link-openssh', action='store_true',
                        help='Install the Core key file reference for the worker account.')
    parser.add_argument('--reload-openssh', action='store_true',
                        help='Reload the standard system OpenSSH listener after configuration.')
    args = parser.parse_args(argv)
    try:
        if args.action == 'prepare':
            require(args.release_dir is not None and args.owner is None
                    and not (args.link_openssh or args.reload_openssh),
                    'Prepare requires a release and runs as the current owner.')
            response = prepare(args.release_dir, args.manifest_sha256, args.profile,
                               python=args.python, worker_path=args.worker_path, discovery_node_id=args.discovery_node_id)
        else:
            require(args.owner is not None and args.release_dir is None and args.python is None
                    and args.worker_path is None and args.discovery_node_id is None,
                    'Install selects only the prepared owner, profile and approved pin.')
            response = install(args.owner, args.manifest_sha256, args.profile, link_openssh=args.link_openssh,
                               reload_openssh=args.reload_openssh)
    except (ValueError, KeyError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        response = {'ok': False, 'ready': False, 'error': type(error).__name__,
                    'message': 'Local installation not confirmed; inspect the original owner intent and OS state.'}
    print(json.dumps(response, ensure_ascii=True))
    return 0 if response['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
