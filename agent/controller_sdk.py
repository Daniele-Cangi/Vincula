# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional owner-local Linux MCP dependencies; never prepares a worker or SSH."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import pwd
import stat
import subprocess
import sys
from uuid import uuid4

import linux_install as INSTALL
import node_registry
import node_ssh
import transfer_storage as STORE

FORMAT = 'vincula-controller-sdk-v1'
REQUIREMENTS = 'agent/requirements.txt'
VENV_PYTHON = 'bin/python'
INTENT = 'intent.json'
PROBE = '''import importlib.metadata as m,json,sys
from mcp.server import MCPServer
from pydantic import BaseModel
print(json.dumps({'python': list(sys.version_info[:3]), 'versions': dict(sorted((d.metadata['Name'].lower(),d.version) for d in m.distributions()))}))'''
IDENTITY = '''import json,sys
print(json.dumps({'executable':sys.executable,'version':list(sys.version_info[:3])}))'''


def run(argv):
    # --isolated alone still reads global/site pip.conf. The explicit null
    # config disables every pip configuration file, including the venv config.
    # No inherited Python/pip configuration, user site, index hooks or PATH tools.
    return subprocess.run([str(x) for x in argv], env={'HOME': pwd.getpwuid(os.getuid()).pw_dir,
        'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'PIP_CONFIG_FILE': os.devnull}, stdin=subprocess.DEVNULL,
        capture_output=True, check=True, timeout=600)


def interpreter(path):
    path = INSTALL.owner_python(path)
    observed = json.loads(run([path, '-I', '-B', '-c', IDENTITY]).stdout)
    INSTALL.require(observed['version'] >= [3, 10, 0], 'MCP SDK requires Python >= 3.10.')
    actual = path.resolve(strict=True)
    return {'path': str(path), 'resolved': str(actual), 'sha256': sha256(actual.read_bytes()).hexdigest(),
            'version': observed['version']}


def catalog_identity(path, account):
    path = INSTALL.absolute_path(path)
    INSTALL.require(path.resolve(strict=True) == path, 'Use an unredirected catalog.')
    INSTALL.private_read(path, account)
    return node_registry.load_service(path, 'linux', node_ssh.EMPTY_CONFIG).local_id


def source_requirements(source, pin):
    source = INSTALL.absolute_path(source)
    manifest = INSTALL.release_manifest(source, pin)
    required = {'agent/controller_sdk.py', 'agent/mcp_entrypoint.py', 'agent/server.py',
                REQUIREMENTS, 'outputs/Windows Dock/windows_ssh.py'}
    INSTALL.require(required <= manifest['files'].keys(), 'The packaged MCP closure is incomplete.')
    return source, manifest['files'][REQUIREMENTS]['sha256']


def storage(account):
    home = INSTALL.absolute_path(account.pw_dir)
    INSTALL.require(home.resolve() == home, 'Use an unredirected owner home.')
    return home / '.local/share/vincula-controller'


def publish_private_directory(target, record_name, record, phase, fault):
    """Publish ownership evidence with its directory in one no-replace rename."""
    STORE._directory(target.parent, create=True)
    with TemporaryDirectory(prefix='.sdk-' + phase + '-', dir=target.parent) as temp:
        stage = Path(temp)
        INSTALL.publish_record(stage / record_name, record)
        fault(phase + '_staged')
        try:
            STORE.publish_new(stage, target)
        except FileExistsError:
            pass  # The winning directory must pass the original record checks.
        STORE._sync_directory(target.parent)
        fault(phase + '_published')


def validate_intent(directory, intent, account, requirements):
    INSTALL.require(intent['format'] == FORMAT and intent['uid'] == account.pw_uid
        and intent['home'] == account.pw_dir and intent['requirements_sha256'] == requirements,
        'SDK ownership or dependencies differ; no implicit upgrade is supported.')
    env = directory / intent['environment']
    INSTALL.require(env.parent == directory and env.name.startswith('sdk-v1-'), 'Invalid SDK environment path.')
    return env


def private_environment(env, intent, account):
    """Never let an owned partial venv redirect pip into another environment."""
    INSTALL.identity(env, account, True)
    for path in env.rglob('*'):
        info = path.lstat()
        INSTALL.require(info.st_uid == account.pw_uid and (not stat.S_ISREG(info.st_mode) or info.st_nlink == 1),
                        'SDK files must belong only to this owner environment.')
        if path.is_symlink():
            target = path.resolve(strict=True)
            # Python builds may add versioned or Unicode executable aliases.
            allowed = path.parent == env / 'bin' and str(target) == intent['interpreter']['resolved']
            INSTALL.require(allowed or (path == env / 'lib64' and target == env / 'lib'),
                            'Foreign SDK redirect; refusing repair or execution.')


def venv_python(env):
    python = env / VENV_PYTHON
    INSTALL.require(python.is_file() and (env / 'pyvenv.cfg').is_file(), 'SDK venv is incomplete.')
    result = run([python, '-I', '-B', '-c', 'import sys; print(sys.prefix)'])
    INSTALL.require(result.stdout.decode().strip() == str(env), 'SDK Python selects a foreign environment.')
    return python


def observe(directory, intent, account, requirements):
    env = validate_intent(directory, intent, account, requirements)
    private_environment(env, intent, account)
    INSTALL.require(INSTALL.private_read(env / 'owner.json', account) == {'operation_id': intent['operation_id']},
                    'Foreign SDK environment; refusing repair.')
    INSTALL.require(catalog_identity(intent['catalog'], account) == intent['local_uuid'], 'Local catalog UUID changed.')
    INSTALL.require(interpreter(intent['interpreter']['path']) == intent['interpreter'], 'Base Python identity changed.')
    if (env / VENV_PYTHON).exists():
        INSTALL.require(str((env / VENV_PYTHON).resolve(strict=True)) == intent['interpreter']['resolved'],
                        'SDK Python no longer uses the original interpreter.')
    return env


def quarantine_incomplete_pip(env, python, version):
    """Preserve a failed bootstrap without trusting pip's possibly stale metadata."""
    paths = json.loads(run([python, '-I', '-B', '-c',
        "import json,sysconfig; print(json.dumps([sysconfig.get_path('purelib'),sysconfig.get_path('platlib')]))"]).stdout)
    candidates = set()
    for value in paths:
        site = INSTALL.absolute_path(value).resolve(strict=True)
        INSTALL.require(site.is_relative_to(env), 'SDK package directory is outside its original environment.')
        candidates.update((site / 'pip', *site.glob('pip-*.dist-info')))
    candidates.update(env / 'bin' / name for name in ('pip', 'pip3', 'pip' + '.'.join(map(str, version[:2]))))
    existing = sorted(path for path in candidates if os.path.lexists(path))
    if existing:
        archive = env / ('.incomplete-pip-' + uuid4().hex)
        STORE._directory(archive, create=True, private=True)
        for path in existing:
            INSTALL.require(not path.is_symlink(), 'Refuse an unexpected pip bootstrap redirect.')
            target = archive / path.relative_to(env)
            STORE._directory(target.parent, create=True, private=True)
            STORE.publish_new(path, target)
            STORE._sync_directory(path.parent)
            STORE._sync_directory(target.parent)
        STORE._sync_directory(env)


def prepare_venv(env, intent, account):
    """Resume only the original owned venv, including interrupted ensurepip."""
    bootstrap = [intent['interpreter']['path'], '-I', '-B', '-m', 'venv', env]
    if not (env / 'pyvenv.cfg').is_file() or not (env / VENV_PYTHON).is_file():
        run(bootstrap)
    private_environment(env, intent, account)
    python = venv_python(env)
    command = [python, '-I', '-B', '-m', 'pip', '--isolated', 'install', '--help']
    try:
        run(command)
    except subprocess.CalledProcessError:
        # Load the installer without writing or accessing the network.
        # pyvenv.cfg/bin/python can outlive a failed ensurepip. Stale metadata
        # can also make ensurepip --upgrade skip an unimportable pip package.
        quarantine_incomplete_pip(env, python, intent['interpreter']['version'])
        run(bootstrap)
        private_environment(env, intent, account)
        python = venv_python(env)
        run(command)
    return python


def qualified(env):
    python = venv_python(env)
    run([python, '-I', '-B', '-m', 'pip', 'check'])
    observed = json.loads(run([python, '-I', '-B', '-c', PROBE]).stdout)
    versions = observed['versions']
    INSTALL.require(versions.get('mcp') == '2.3.0' and versions.get('pydantic', '').split('.')[:1] == ['2']
        and int(versions['pydantic'].split('.')[1]) >= 11, 'Installed SDK does not satisfy packaged requirements.')
    return observed


def ready(intent):
    return {'ok': True, 'state': 'sdk_prepared', 'ready': False, 'sdk_ready': True, 'stdio_verified': False,
            'local_uuid': intent['local_uuid'], 'ssh_ready': False,
            'client_config': {'mcpServers': {'vincula': {'command': '/usr/bin/vincula-core', 'args': ['mcp-serve']}}}}


def prepare_sdk(source, approved_sha256, catalog, *, python=None, _account=None, _fault=lambda _phase: None):
    """Create at the final path. Exact retries only resume this owner's intent."""
    INSTALL.core_service.linux_only()
    account = _account or pwd.getpwuid(os.getuid())
    INSTALL.require(account.pw_uid == os.getuid(), 'Run as the selected owner.')
    source, requirements = source_requirements(source, approved_sha256)
    local_uuid = catalog_identity(catalog, account)
    directory = storage(account)
    if os.path.lexists(directory):
        INSTALL.require(os.path.lexists(directory / INTENT), 'Foreign SDK storage has no owner intent.')
    else:
        base = interpreter(python or '/usr/bin/python3')
        intent = {'format': FORMAT, 'uid': account.pw_uid, 'home': account.pw_dir,
            'operation_id': str(uuid4()), 'source': str(source), 'artifact_sha256': approved_sha256,
            'requirements_sha256': requirements, 'interpreter': base,
            'catalog': str(INSTALL.absolute_path(catalog)), 'local_uuid': local_uuid,
            'environment': 'sdk-v1-' + uuid4().hex}
        publish_private_directory(directory, INTENT, intent, 'storage', _fault)
    STORE._directory(directory, private=True)
    with INSTALL.preparation_lock(directory):
        path = directory / INTENT
        intent = INSTALL.private_read(path, account)
        INSTALL.require(intent['catalog'] == str(catalog) and intent['local_uuid'] == local_uuid
            and (python is None or str(python) == intent['interpreter']['path']), 'Original SDK choices differ.')
        env = validate_intent(directory, intent, account, requirements)
        if not os.path.lexists(env):
            publish_private_directory(env, 'owner.json', {'operation_id': intent['operation_id']},
                                      'environment', _fault)
        env = observe(directory, intent, account, requirements)
        completion = directory / 'complete.json'
        if not os.path.lexists(completion):
            # venv and pip run only before a durable completion. No relocation:
            # console-script shebangs reference this final versioned path.
            python_path = prepare_venv(env, intent, account)
            run([python_path, '-I', '-B', '-m', 'pip', '--isolated', 'install',
                 '--disable-pip-version-check', '--no-cache-dir', '-r', source / REQUIREMENTS])
            INSTALL.publish_record(completion, {'operation_id': intent['operation_id'], 'observed': qualified(env)})
        receipt = INSTALL.private_read(completion, account)
        INSTALL.require(receipt == {'operation_id': intent['operation_id'], 'observed': qualified(env)},
                        'SDK dependencies changed since completion.')
        return ready(intent)


def serve(source, approved_sha256, *, _account=None):
    INSTALL.core_service.linux_only()
    account = _account or pwd.getpwuid(os.getuid())
    source, requirements = source_requirements(source, approved_sha256)
    directory = storage(account)
    STORE._directory(directory, private=True)
    intent = INSTALL.private_read(directory / INTENT, account)
    env = observe(directory, intent, account, requirements)
    receipt = INSTALL.private_read(directory / 'complete.json', account)
    INSTALL.require(receipt == {'operation_id': intent['operation_id'], 'observed': qualified(env)},
                    'SDK completion no longer matches installed dependencies.')
    environment = {'HOME': account.pw_dir, 'USER': account.pw_name, 'LOGNAME': account.pw_name,
        'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'VINCULA_NODE_REGISTRY': intent['catalog']}
    os.execve(str(env / VENV_PYTHON), [str(env / VENV_PYTHON), '-I', '-B',
              str(source / 'agent/mcp_entrypoint.py')], environment)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare-sdk', 'mcp-serve'))
    parser.add_argument('--release-dir', required=True, type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--catalog', type=Path)
    parser.add_argument('--python', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == 'mcp-serve':
            INSTALL.require(args.catalog is None and args.python is None, 'Serve uses original owner SDK choices.')
            serve(args.release_dir, args.manifest_sha256)
        else:
            response = prepare_sdk(args.release_dir, args.manifest_sha256,
                args.catalog or Path.home() / '.config/vincula/nodes.json', python=args.python)
            print(json.dumps(response))
            return 0
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        # Never put diagnostics on MCP stdout.
        print(json.dumps({'ok': False, 'ready': False, 'sdk_ready': False,
            'error': 'SDK preparation or validation failed; inspect owner intent; Python >=3.10 and python3-venv required.'}),
            file=sys.stderr if args.action == 'mcp-serve' else sys.stdout)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
