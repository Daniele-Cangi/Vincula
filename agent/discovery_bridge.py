# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Optional local Discovery observation, without changing Core routes or access.

The public peers CLI initializes its store. Invoke it only against our private
SQLite backup, never the original state. A normal mode=ro connection can perform
SQLite WAL/SHM bookkeeping; this promises unchanged logical source data/schema,
not physical zero writes to every SQLite sidecar. No private Discovery imports.
"""

from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from threading import Thread
import time
from typing import Literal
from uuid import UUID, uuid4

import transfer_storage

Status = Literal['available', 'unavailable', 'unsupported', 'invalid']
LinkState = Literal['not_associated', 'associated_unlinked', 'linked', 'ambiguous']
MAX_OUTPUT = 1024 * 1024
MAX_DATABASE = 16 * 1024 * 1024
MAX_PEERS = 1024


@dataclass(frozen=True)
class Installation:
    """Trusted local operator/test override, never an MCP command argument."""
    executable: Path
    module: bool = True


def _result(registry, status: Status, *, peers=None, schema=None, reason=None):
    return {'status': status, 'origin_node_id': registry.local_id,
            'bridge_schema_version': 1, 'discovery_schema_version': schema,
            'discovery_package_version': None, 'peers': peers or [], 'reason': reason,
            'core_authorization': 'unobserved', 'core_policy': 'unchanged',
            'observed_address_is_ssh_endpoint': False}


def _uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError('Discovery identities must be canonical UUIDs.')
    return value


def _metadata_text(value, *, nullable=False):
    if nullable and value is None:
        return
    if (not isinstance(value, str) or not 1 <= len(value) <= 128
            or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in value)):
        raise ValueError('Discovery metadata must be bounded control-free text.')


def _peer(value):
    fields = {'node_id', 'state', 'policy', 'presence', 'last_seen', 'address'}
    if not isinstance(value, dict) or not fields <= value.keys():
        raise ValueError('Incomplete Discovery peer record.')
    peer = {field: value[field] for field in fields}
    _uuid(peer['node_id'])
    _metadata_text(peer['state'])
    _metadata_text(peer['policy'], nullable=True)
    _metadata_text(peer['presence'])
    peer['known_values'] = {
        'state': peer['state'] in ('pending', 'associated', 'revoked'),
        'policy': peer['policy'] in (None, 'presence_only'),
        'presence': peer['presence'] in ('available', 'offline', 'unknown'),
    }
    last_seen, address = peer['last_seen'], peer['address']
    if last_seen is not None and (type(last_seen) is not int or not 0 <= last_seen < 2 ** 63):
        raise ValueError('Invalid Discovery observation timestamp.')
    if address is not None and (not isinstance(address, str) or len(address) > 1024
                                or any(ord(char) < 32 for char in address)):
        raise ValueError('Invalid observed Discovery address.')
    return peer


def _link(peer, registry):
    state: LinkState = 'not_associated'
    target = None
    alias = 'discovery-' + UUID(peer['node_id']).hex
    matches = [_uuid(node.node_id) for node in registry.nodes if alias in node.aliases]
    if peer['state'] == 'associated':
        state = 'associated_unlinked'
        if len(matches) > 1:
            state = 'ambiguous'
        elif matches:
            target, state = matches[0], 'linked'
    return dict(peer, link_state=state, core_node_id=target,
                existing_core_node_ids=matches, core_authorization='unobserved')


def parse_peers(payload, registry):
    """Validate public JSON schema 1 and observe only pre-existing Core aliases."""
    try:
        if isinstance(payload, (bytes, str)):
            if len(payload) > MAX_OUTPUT:
                raise ValueError('Discovery output exceeds its bound.')
            payload = json.loads(payload)
        if not isinstance(payload, dict) or type(payload.get('schema_version')) is not int:
            raise ValueError('Missing Discovery schema version.')
        if payload['schema_version'] != 1:
            return _result(registry, 'unsupported', schema=payload['schema_version'],
                           reason='unsupported_schema')
        entries = payload.get('peers')
        if not isinstance(entries, list) or len(entries) > MAX_PEERS:
            raise ValueError('Invalid or excessive Discovery peer list.')
        peers = [_peer(value) for value in entries]
        if len({peer['node_id'] for peer in peers}) != len(peers):
            raise ValueError('Duplicate Discovery identity.')
        return _result(registry, 'available', peers=[_link(peer, registry) for peer in peers], schema=1)
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
        return _result(registry, 'invalid', reason='invalid_peers_document')


def _state_directory():
    if sys.platform == 'win32':
        base = Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local')
        return base / 'VinculaDiscovery'
    base = Path(os.environ.get('XDG_STATE_HOME', ''))
    if not base.is_absolute():
        base = Path.home() / '.local' / 'state'
    return base / 'vincula-discovery'


def _installation(state):
    folder = state / 'runtime' / ('Scripts' if sys.platform == 'win32' else 'bin')
    python = folder / ('python.exe' if sys.platform == 'win32' else 'python')
    if python.is_file():
        return Installation(python)
    console = folder / ('vincula-discovery.exe' if sys.platform == 'win32' else 'vincula-discovery')
    if console.is_file():
        return Installation(console, module=False)
    console = shutil.which('vincula-discovery')
    return Installation(Path(console).absolute(), module=False) if console else None


@contextmanager
def _snapshot_directory():
    path = Path(tempfile.gettempdir()).resolve() / ('vincula-discovery-' + uuid4().hex)
    transfer_storage._make_directory(path)
    try:
        transfer_storage._directory(path, private=True)
        yield path
    finally:
        shutil.rmtree(path)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('Discovery inspection deadline exceeded.')
    return remaining


def _backup(source, target, deadline):
    info = transfer_storage._safe(source.lstat())
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_DATABASE:
        raise ValueError('Discovery database is not a bounded regular file.')
    with closing(sqlite3.connect(source.as_uri() + '?mode=ro', timeout=.05)) as original:
        original.execute('PRAGMA query_only=ON')
        original.execute('BEGIN')
        page_size = original.execute('PRAGMA page_size').fetchone()[0]
        page_count = original.execute('PRAGMA page_count').fetchone()[0]
        if page_size * page_count > MAX_DATABASE:
            raise ValueError('Discovery snapshot exceeds its bound.')
        def progress(status, remaining, total):
            _remaining(deadline)
            if total * page_size > MAX_DATABASE:
                raise ValueError('Discovery snapshot exceeds its bound.')
        with closing(sqlite3.connect(target)) as snapshot:
            original.backup(snapshot, pages=64, progress=progress, sleep=.01)


def _run_cli(command, *, timeout):
    """Capture at most MAX_OUTPUT+1 bytes; never invoke shell or contact peers."""
    output = bytearray()
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    def read_output():
        with process.stdout as stream:
            output.extend(stream.read(MAX_OUTPUT + 1))
    reader = Thread(target=read_output, daemon=True)
    reader.start()
    try:
        process.wait(timeout=timeout)
    except BaseException:
        process.kill()
        process.wait(timeout=1)
        raise
    finally:
        reader.join(timeout=1)
    if reader.is_alive():
        raise TimeoutError('Discovery output collection was not confirmed.')
    if process.returncode:
        raise subprocess.CalledProcessError(process.returncode, command)
    if len(output) > MAX_OUTPUT:
        raise ValueError('Discovery CLI exceeded its output bound.')
    return bytes(output)


def _package_version(command, runner, deadline):
    try:
        value = runner(command + ['--version'], timeout=_remaining(deadline))
        text = value.decode('utf-8').strip()
        if text.startswith('vincula-discovery ') and len(text) <= 120:
            return text.removeprefix('vincula-discovery ')
    except Exception:
        pass  # Package metadata is optional; the public peers schema is decisive.
    return None


def inspect_discovery(registry, *, source=None, installation=None, runner=None, timeout=3.0):
    """Inspect this origin only; overrides are trusted operator/test dependencies.

    source is an existing state directory, installation an Installation object,
    and runner accepts (argv, timeout=seconds) returning public peers JSON bytes.
    No registry, route, credential, profile, or authorization is created/changed.
    """
    try:
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 10:
            raise ValueError('Use a finite inspection timeout of at most 10 seconds.')
        deadline = time.monotonic() + timeout
        state = Path(source) if source is not None else _state_directory()
        database = state / 'peers.sqlite3'
        if not database.is_file():
            return _result(registry, 'unavailable', reason='state_absent')
        transfer_storage._directory(state)
        installed = installation if installation is not None else _installation(state)
        if installed is None or not Path(installed.executable).is_absolute() or not Path(installed.executable).is_file():
            return _result(registry, 'unavailable', reason='runtime_absent')
        with _snapshot_directory() as snapshot:
            _backup(database, snapshot / 'peers.sqlite3', deadline)
            command = ([str(installed.executable), '-I', '-B', '-m', 'vincula_discovery']
                       if installed.module else [str(installed.executable)])
            cli = runner or _run_cli
            version = _package_version(command, cli, deadline)
            command += ['peers', '--state-dir', str(snapshot)]
            payload = cli(command, timeout=_remaining(deadline))
            result = parse_peers(payload, registry)
            result['discovery_package_version'] = version
            return result
    except (OSError, sqlite3.Error, subprocess.SubprocessError, TimeoutError):
        return _result(registry, 'unavailable', reason='inspection_failed')
    except (ValueError, TypeError, AttributeError):
        return _result(registry, 'invalid', reason='invalid_local_inspection')
    except Exception:
        return _result(registry, 'unavailable', reason='inspection_failed')
