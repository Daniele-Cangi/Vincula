# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Prepare one fresh owner-local Core runtime; no service, SSH or remote effects.

An immutable private intent owns the staging tree and original UUIDs. Confirmed
artifacts are observed, never overwritten; policy recovery compares the original
preimage/postimage rather than replaying a setter after an uncertain apply.
"""

import argparse
from contextlib import closing
import ctypes
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import sys
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jobs
import node_access
import node_owner
import nodes

MAX_DOCUMENT = 1024 * 1024
STORE = jobs.transfer_storage


class SetupConflict(ValueError):
    """Existing or changed state is not owned by this original setup intent."""


def _require(condition, message):
    if not condition:
        raise SetupConflict(message)


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _target(value):
    path = Path(value)
    _require(path.is_absolute() and '..' not in path.parts
             and not any(ord(char) < 32 or ord(char) == 127 for char in str(path))
             and path.resolve() == path, 'Use a canonical absolute local target without links.')
    return path


def _bytes(path, *, private=False):
    with STORE._open(path, private=private) as stream:
        value = stream.read(MAX_DOCUMENT + 1)
    _require(len(value) <= MAX_DOCUMENT, 'Local setup input exceeds its bound.')
    return value


def _read(path):
    return json.loads(_bytes(path, private=True))


def _publish(path, raw):
    """Same-directory atomic no-replace publication; original receipts are immutable."""
    if os.path.lexists(path):
        _require(_bytes(path, private=True) == raw, 'An original setup artifact differs.')
        return
    stage = path.parent / ('.setup-part-' + uuid4().hex)
    try:
        with STORE._open(stage, create=True, write=True, private=True) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(stage, path)
    finally:
        stage.unlink(missing_ok=True)
    STORE._sync_directory(path.parent)


def _record(path, value):
    _publish(path, _canonical(value))


def _source():
    folder = Path(__file__).resolve().parent
    names = (*jobs.HELPERS, 'local_setup.py', 'node_owner.py', 'node_access.py', 'nodes.py', 'desktop_layout.py')
    return {'path': str(folder), 'files': {name: sha256(_bytes(folder / name)).hexdigest() for name in names}}


def _service_markers(root):
    if root != jobs.ROOT or sys.platform != 'linux':
        return ()
    user_units = Path.home() / '.config/systemd/user'
    return (user_units / 'vincula-agent-worker.service', user_units / 'vincula-core-worker.service',
            Path('/etc/systemd/system/vincula-core-worker.service'))


def _owner():
    return STORE._windows_account()[1] if jobs.WINDOWS else str(os.getuid())


def _preflight_ancestors(root, catalog):
    runtime = node_owner.runtime_for(root)
    for path in (root, catalog):
        parent = path.parent
        while not os.path.lexists(parent):
            parent = parent.parent
        STORE._directory(parent)
        node_access._ancestors(runtime, parent / '.local-setup-preflight')


def _request(profile, root, catalog, label, authorized_roots, flags):
    _require(type(profile) is str and profile in ('ask', 'full'), 'Choose Ask or Full explicitly.')
    _require(all(type(value) is bool for value in flags.values()), 'Use explicit boolean file opt-ins.')
    if label is not None:
        _require(type(label) is str and bool(label.strip()) and len(label) <= 120 and label.isprintable(), 'Use a bounded node label.')
    runtime = node_owner.runtime_for(root)
    checked = node_access._roots(runtime, authorized_roots)
    return {'root': str(root), 'catalog': str(catalog), 'profile': profile, 'label': label,
            'authorized_roots': checked, **flags}


def _load_intent(journal, request, source):
    path = journal / 'intent.json'
    STORE._directory(journal, private=True)
    _require(path.is_file(), 'Existing setup storage has no original intent; inspect it locally.')
    value = _read(path)
    _require(value.get('format') == 'vincula-fresh-local-setup' and value.get('version') == 1,
             'Unsupported original setup intent.')
    _require(value['request'] == request and value['source'] == source,
             'The original setup choices or trusted source bytes changed.')
    _require(value['owner'] == _owner(), 'Original setup belongs to a different operating-system account.')
    return value


def _intent(journal, request, source):
    if os.path.lexists(journal):
        return _load_intent(journal, request, source)
    root, catalog = Path(request['root']), Path(request['catalog'])
    _require(not os.path.lexists(root) and not os.path.lexists(catalog),
             'Fresh setup refuses an existing runtime or catalog. Use the existing installation workflow.')
    _require(not any(os.path.lexists(path) for path in _service_markers(root)),
             'An existing local Core service requires its own installation/update workflow.')
    STORE._directory(journal.parent, create=True)
    stage = journal.parent / ('.' + journal.name + '.preparing-' + uuid4().hex)
    STORE._make_directory(stage)
    original = _identity(stage)
    label = request['label'] or ''.join(char if char.isprintable() else ' ' for char in socket.gethostname()).strip()[:120] or 'Local node'
    value = {'format': 'vincula-fresh-local-setup', 'version': 1, 'operation_id': str(uuid4()),
             'node_id': str(uuid4()), 'state_id': str(uuid4()), 'request': request, 'label': label,
             'source': source, 'owner': _owner()}
    try:
        _record(stage / 'intent.json', value)
        try:
            _publish_root(stage, journal)
        except OSError as error:
            if (not isinstance(error, FileExistsError) and error.errno != errno.ENOTEMPTY
                    or not os.path.lexists(journal)):
                raise
            # A concurrent initializer can win only with a complete published
            # intent. Observe that original; never reclaim an empty foreign dir.
            return _load_intent(journal, request, source)
        return value
    finally:
        if os.path.lexists(stage):
            _require(_identity(stage) == original, 'The unpublished intent directory was replaced.')
            shutil.rmtree(stage)


def _identity(path):
    return node_access._identity(STORE._safe(path.lstat()))


def _state(database):
    with node_access._database(database, write=False) as db:
        return jobs.resource_policy.state_id(db)


def _verify_prepared(root, receipt, intent):
    STORE._directory(root, private=True)
    _require(_identity(root) == receipt['root'], 'The original prepared runtime directory changed.')
    database = root / 'jobs.sqlite3'
    _require(_identity(database) == receipt['database'] and _state(database) == intent['state_id'],
             'The original runtime database identity changed.')
    for name in jobs.HELPERS:
        _require(_identity(root / name) == receipt['helpers'][name]
                 and sha256(_bytes(root / name, private=True)).hexdigest() == intent['source']['files'][name],
                 'A confirmed runtime helper changed; it will not be overwritten.')


def _prepare_tree(journal, intent, fault):
    receipt_path, stage = journal / 'prepared.json', journal / 'runtime-prepared'
    if receipt_path.is_file():
        return _read(receipt_path)
    STORE._directory(stage, create=True, private=True)
    source = Path(intent['source']['path'])
    for name in jobs.HELPERS:
        raw = _bytes(source / name)
        _require(sha256(raw).hexdigest() == intent['source']['files'][name], 'Trusted source changed during preparation.')
        _publish(stage / name, raw)
    fault('helpers_prepared')
    database = stage / 'jobs.sqlite3'
    if not os.path.lexists(database):
        with STORE._open(database, create=True, write=True, private=True):
            pass
    with closing(sqlite3.connect(database.as_uri() + '?mode=rw', uri=True)) as db:
        empty = db.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone() is None
    if empty:
        jobs.initialize_schema(database, state_id=intent['state_id'])
    _require(_state(database) == intent['state_id'], 'Unrecognized partially prepared database; no initialization was repeated.')
    STORE._sync_directory(stage)
    fault('schema_prepared')
    receipt = {'root': _identity(stage), 'database': _identity(database),
               'helpers': {name: _identity(stage / name) for name in jobs.HELPERS}}
    _record(receipt_path, receipt)
    return receipt


def _publish_root(stage, root):
    if sys.platform == 'win32':
        os.rename(stage, root)  # Windows refuses any existing destination directory.
    elif sys.platform == 'linux':
        libc = ctypes.CDLL(None, use_errno=True)
        rename = getattr(libc, 'renameat2', None)
        _require(rename is not None, 'Fresh publication requires the OS no-replace directory operation.')
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(stage), -100, os.fsencode(root), 1):  # RENAME_NOREPLACE
            raise OSError(ctypes.get_errno(), 'Could not publish the fresh runtime without replacement.')
    else:
        raise SetupConflict('Fresh runtime publication currently supports Linux and Windows.')
    STORE._sync_directory(stage.parent)
    STORE._sync_directory(root.parent)


def _catalog(catalog, intent):
    document = {'local': intent['node_id'], 'nodes': [{'id': intent['node_id'], 'label': intent['label'],
                 'family': 'windows' if jobs.WINDOWS else 'linux'}]}
    if os.path.lexists(catalog):
        _require(nodes.snapshot(catalog)['registry'] == document, 'The catalog does not match the original local node.')
        return
    if catalog.parent.exists():
        STORE._directory(catalog.parent)
        node_access._ancestors(node_owner.runtime_for(Path(intent['request']['root'])), catalog)
    else:
        STORE._directory(catalog.parent, create=True, private=True)
    nodes.execute({'action': 'add', 'node': document['nodes'][0], 'local': True, 'expected_revision': None}, catalog)
    STORE._sync_directory(catalog.parent)


def _postimage(plan):
    value = json.loads(json.dumps(plan['before']))
    requested = plan['requested']
    value.update(profile=requested['profile'], native_enabled=True)
    for name in ('large_file', 'copy_metadata', 'endpoint_binding'):
        value[name]['enabled'] = requested[name]
    additions = [{'alias': root['alias'], 'directory': root['path'], 'writable': int(root['writable'])}
                 for root in requested['authorized_roots'] if root['alias'] in plan['effects']['new_grants']]
    value['grants'] = sorted(value['grants'] + additions, key=lambda grant: grant['alias'])
    return value


def _owner_access(journal, intent, runtime, catalog, fault):
    record = journal / 'owner-plan.json'
    request = intent['request']
    if not record.is_file():
        planned = node_access.plan(runtime, operation_id=intent['operation_id'], catalog_path=catalog,
            node_id=intent['node_id'], profile=request['profile'],
            authorized_roots=[{key: root[key] for key in ('alias', 'path', 'writable')} for root in request['authorized_roots']],
            file_access=request['file_access'], copy_metadata=request['copy_metadata'], endpoint_binding=request['endpoint_binding'])
        _record(record, {'planned': planned, 'postimage': _postimage(planned['plan'])})
    original = _read(record)
    planned, expected = original['planned'], original['postimage']
    body = planned['plan']
    _require(node_access._paths(runtime, catalog, intent['node_id']) == {name: body[name] for name in ('root', 'database', 'catalog')},
             'Original owner setup paths or catalog changed.')
    _require(node_access._roots(runtime, [{key: root[key] for key in ('alias', 'path', 'writable')}
                                        for root in request['authorized_roots']]) == request['authorized_roots'],
             'An authorized directory identity changed.')
    with node_access._database(runtime.DATABASE, write=False) as db:
        observed, _ = node_access._before(runtime, db)
        _require(jobs.resource_policy.state_id(db) == intent['state_id'], 'Original runtime state UUID changed.')
    if observed == expected:
        return 'original_target_observed'
    _require(observed == body['before'], 'Owner configuration is neither the original preimage nor its exact target.')
    fault('owner_planned')
    node_access.apply(runtime, plan=body, expected_plan_sha256=planned['plan_sha256'])
    fault('owner_applied')
    return 'applied'


def setup(profile, *, state_root=None, catalog=None, label=None, authorized_roots=None,
          file_access=False, copy_metadata=False, endpoint_binding=False, _fault=lambda _phase: None):
    """Prepare an owner-selected new runtime, or resume its matching original intent."""
    root = _target(jobs.ROOT if state_root is None else state_root)
    catalog = _target(nodes.registry_path() if catalog is None else catalog)
    source = _source()
    source_path = Path(source['path'])
    _require(not root.is_relative_to(source_path) and not source_path.is_relative_to(root), 'Runtime and source must be separate.')
    _require(not catalog.is_relative_to(source_path), 'The catalog must not change the trusted source directory.')
    journal = root.parent / ('.' + root.name + '.local-setup')
    _require(catalog != root and not catalog.is_relative_to(journal), 'The catalog must be separate from setup storage.')
    _require(catalog not in {root / name for name in (*jobs.HELPERS, 'jobs.sqlite3')},
             'The catalog must not replace a runtime helper or database.')
    _preflight_ancestors(root, catalog)
    request = _request(profile, root, catalog, label, [] if authorized_roots is None else authorized_roots,
                       dict(file_access=file_access, copy_metadata=copy_metadata, endpoint_binding=endpoint_binding))
    intent = _intent(journal, request, source)
    with jobs.process_lock(journal / 'setup.lock'):
        _require(_read(journal / 'intent.json') == intent, 'Original intent changed before setup acquired its lock.')
        _fault('intent_recorded')
        _require(not os.path.lexists(root) or (journal / 'prepared.json').is_file(),
                 'An existing runtime has no original preparation receipt.')
        receipt = _prepare_tree(journal, intent, _fault)
        if os.path.lexists(root):
            _require(not os.path.lexists(journal / 'runtime-prepared'), 'A foreign runtime exists beside the original staging tree.')
        else:
            _verify_prepared(journal / 'runtime-prepared', receipt, intent)
            _publish_root(journal / 'runtime-prepared', root)
        _verify_prepared(root, receipt, intent)
        _fault('root_published')
        _catalog(catalog, intent)
        _fault('catalog_published')
        runtime = node_owner.runtime_for(root)
        observation = _owner_access(journal, intent, runtime, catalog, _fault)
        result = {'ok': True, 'state': 'configured', 'ready': False, 'operation_id': intent['operation_id'],
                  'node_id': intent['node_id'], 'state_id': intent['state_id'], 'profile': profile,
                  'state_root': str(root), 'catalog': str(catalog), 'helpers_prepared': len(jobs.HELPERS),
                  'source_sha256': sha256(_canonical(source)).hexdigest(), 'owner_configuration': observation,
                  'worker_ready': False, 'ssh_ready': False, 'service_installed': False,
                  'remaining_steps': ['Start and verify the owner-local worker.',
                                      'Configure and verify authenticated SSH routes for remote use.',
                                      'Use the platform installer for login-independent startup.']}
        _fault('configured')
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=('ask', 'full'))
    parser.add_argument('--state-root', type=Path)
    parser.add_argument('--catalog', type=Path)
    parser.add_argument('--label')
    parser.add_argument('--grant', nargs=2, action='append', default=[], metavar=('ALIAS', 'DIRECTORY'))
    parser.add_argument('--write-grant', nargs=2, action='append', default=[], metavar=('ALIAS', 'DIRECTORY'))
    for name in ('file-access', 'copy-metadata', 'endpoint-binding'):
        parser.add_argument('--' + name, action='store_true')
    args = parser.parse_args(argv)
    try:
        roots = [{'alias': alias, 'path': path, 'writable': writable}
                 for entries, writable in ((args.grant, False), (args.write_grant, True)) for alias, path in entries]
        result = setup(args.profile, state_root=args.state_root, catalog=args.catalog, label=args.label,
                       authorized_roots=roots, file_access=args.file_access,
                       copy_metadata=args.copy_metadata, endpoint_binding=args.endpoint_binding)
    except (ValueError, OSError, sqlite3.Error) as error:
        result = {'ok': False, 'state': 'not_configured', 'ready': False,
                  'error': {'type': type(error).__name__, 'message': str(error)}}
    print(json.dumps(result, ensure_ascii=True, allow_nan=False))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
