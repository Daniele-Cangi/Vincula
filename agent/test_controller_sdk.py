# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable owner fixtures. Dependency acquisition is the only fake boundary.

Set VINCULA_TEST_WHEELHOUSE to run the real installed-SDK stdio qualification.
No global pip, catalogs, keys, service manager or client settings are touched.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

if sys.platform.startswith('linux'):
    import controller_sdk as SDK


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux owner-local controller SDK')
class SDKTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-sdk-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.home = self.base / 'home'
        self.home.mkdir(mode=0o700)
        self.account = SimpleNamespace(pw_dir=str(self.home), pw_uid=os.getuid(), pw_name='sdk-fixture')
        self.catalog = self.home / 'catalog/nodes.json'
        self.catalog.parent.mkdir(mode=0o700)
        self.local = str(uuid4())
        self.document = {'local': self.local, 'nodes': [{'id': self.local, 'label': 'Origin fixture', 'family': 'linux'}]}
        SDK.INSTALL.publish_record(self.catalog, self.document)
        repository = Path(__file__).resolve().parents[1]
        fixture = self.base / 'git-source'
        fixture.mkdir()
        sys.path.insert(0, str(repository / 'tools'))
        from build_core_release import selected_entry, build
        candidates = [*repository.glob('agent/*'), repository / 'LICENSE',
                      repository / 'outputs/Windows Dock/windows_ssh.py']
        for path in candidates:
            name = path.relative_to(repository).as_posix()
            if not selected_entry(name) or not path.is_file():
                continue
            target = fixture / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        def git(*args):
            subprocess.run(['git', '-C', str(fixture), *args], check=True, capture_output=True)
        git('init', '-q')
        git('add', '.')
        git('-c', 'user.name=SDK fixture', '-c', 'user.email=sdk@example.invalid', 'commit', '-qm', 'Private fixture')
        self.source = self.base / 'release'
        self.pin = build(fixture, 'HEAD', self.source)['artifact_sha256']
        self.manifest = json.loads((self.source / '_release-manifest.json').read_bytes())
        shutil.rmtree(fixture)  # MCP must work from the built artifact alone.
        self.before = self.catalog.read_bytes(), self.catalog.stat().st_ino

    def write_manifest(self):
        raw = json.dumps(self.manifest, indent=2).encode()
        (self.source / '_release-manifest.json').write_bytes(raw)
        return sha256(raw).hexdigest()

    def prepare(self, **kw):
        return SDK.prepare_sdk(self.source, self.pin, self.catalog, _account=self.account, **kw)

    def intent(self):
        return SDK.INSTALL.private_read(SDK.storage(self.account) / 'intent.json', self.account)

    def test_invalid_source_catalog_and_interpreter_have_no_install_effect(self):
        for kw in ({'python': Path('/missing/python')},):
            with self.assertRaises((ValueError, OSError)):
                self.prepare(**kw)
        self.assertFalse((SDK.storage(self.account) / 'intent.json').exists())
        self.assertEqual((self.catalog.read_bytes(), self.catalog.stat().st_ino), self.before)
        with patch.object(SDK, 'run', side_effect=AssertionError('No commands on invalid source')):
            with self.assertRaises(ValueError):
                SDK.prepare_sdk(self.source, '0' * 64, self.catalog, _account=self.account)

    def test_foreign_sdk_storage_is_refused_without_adoption(self):
        directory = SDK.storage(self.account)
        SDK.STORE._directory(directory, create=True, private=True)
        (directory / 'sentinel').write_bytes(b'foreign')
        with patch.object(SDK, 'run', side_effect=AssertionError('No command for foreign SDK')):
            with self.assertRaisesRegex(ValueError, 'Foreign SDK storage'):
                self.prepare()
        self.assertEqual(['sentinel'], [p.name for p in directory.iterdir()])

    def test_atomic_storage_and_environment_publication_recover_each_boundary(self):
        for phase in ('storage_staged', 'storage_published', 'environment_staged', 'environment_published'):
            with self.subTest(phase=phase):
                directory = SDK.storage(self.account)
                def fault(observed):
                    if observed == phase:
                        raise RuntimeError('simulated process loss')
                with self.assertRaisesRegex(RuntimeError, 'simulated process loss'):
                    self.prepare(_fault=fault)
                previous = self.intent() if directory.exists() else None
                if previous is not None:
                    environment = directory / previous['environment']
                    marker = environment / 'owner.json'
                    self.assertEqual(environment.exists(), marker.exists())
                    inode = environment.stat().st_ino if environment.exists() else None
                # Reach dependency acquisition on retry: no fake completed SDK.
                original = SDK.run
                def no_acquisition(argv):
                    if 'install' in argv and '--help' not in argv:
                        raise subprocess.CalledProcessError(1, argv)
                    return original(argv)
                with patch.object(SDK, 'run', side_effect=no_acquisition):
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.prepare()
                if previous is not None:
                    self.assertEqual(previous, self.intent())
                    if inode is not None:
                        self.assertEqual(inode, environment.stat().st_ino)
                self.assertFalse((directory / 'complete.json').exists())
                shutil.rmtree(directory)  # Only this disposable fixture's SDK.

    def test_run_disables_all_pip_configuration_files(self):
        with patch.object(SDK.subprocess, 'run') as command:
            SDK.run(['/usr/bin/python3', '-I', '-B', '-m', 'pip', '--isolated', 'check'])
        self.assertEqual(os.devnull, command.call_args.kwargs['env']['PIP_CONFIG_FILE'])
        self.assertEqual({'HOME', 'PATH', 'LANG', 'PIP_CONFIG_FILE'}, set(command.call_args.kwargs['env']))

    def test_pip_failure_preserves_private_original_intent_without_completion(self):
        original = SDK.run
        def fail(argv):
            if 'install' in argv and '--help' not in argv:
                raise subprocess.CalledProcessError(1, argv)
            return original(argv)
        with patch.object(SDK, 'run', side_effect=fail):
            with self.assertRaises(subprocess.CalledProcessError):
                self.prepare()
            intent = self.intent()
            environment = SDK.storage(self.account) / intent['environment']
            inode = environment.stat().st_ino
            with self.assertRaises(subprocess.CalledProcessError):
                self.prepare()
        self.assertEqual(intent, self.intent())
        self.assertEqual(inode, environment.stat().st_ino)
        self.assertFalse((SDK.storage(self.account) / 'complete.json').exists())
        self.assertEqual((self.catalog.read_bytes(), self.catalog.stat().st_ino), self.before)
        # Even an owned incomplete intent must not let pip follow a foreign bin.
        foreign = self.base / 'foreign-bin'
        foreign.mkdir()
        (foreign / 'sentinel').write_bytes(b'untouched')
        shutil.rmtree(environment / 'bin')
        (environment / 'bin').symlink_to(foreign, target_is_directory=True)
        with patch.object(SDK, 'run', side_effect=AssertionError('No command through a foreign redirect')):
            with self.assertRaisesRegex(ValueError, 'Foreign SDK redirect'):
                self.prepare()
        self.assertEqual(b'untouched', (foreign / 'sentinel').read_bytes())
        (environment / 'bin').unlink()
        # A foreign directory at the exact intended final path is not repaired.
        (environment / 'owner.json').unlink()
        sentinel = environment / 'sentinel'
        sentinel.write_bytes(b'foreign')
        with patch.object(SDK, 'run', side_effect=AssertionError('No foreign SDK commands')):
            with self.assertRaises(FileNotFoundError):
                self.prepare()
        self.assertEqual(b'foreign', sentinel.read_bytes())

    def test_failed_ensurepip_recovers_original_venv_with_missing_or_broken_pip(self):
        original = SDK.run
        for broken_metadata in (False, True):
            with self.subTest(broken_metadata=broken_metadata):
                broken_source = b"raise RuntimeError('interrupted pip bootstrap')\n"
                def interrupted(argv):
                    if 'venv' in argv:
                        # Real venv markers/python exist before ensurepip fails.
                        original([*argv, '--without-pip'])
                        environment = Path(argv[-1])
                        if broken_metadata:
                            original([environment / SDK.VENV_PYTHON, '-I', '-B', '-m', 'ensurepip'])
                            package = next(environment.glob('lib/python*/site-packages/pip'))
                            self.assertTrue(list(package.parent.glob('pip-*.dist-info')))
                            (package / '_internal/commands/install.py').write_bytes(broken_source)
                        raise subprocess.CalledProcessError(1, argv)
                    return original(argv)
                with patch.object(SDK, 'run', side_effect=interrupted):
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.prepare()
                directory = SDK.storage(self.account)
                intent = self.intent()
                environment = directory / intent['environment']
                evidence = (environment.stat().st_ino, (directory / SDK.INTENT).read_bytes(), self.catalog.read_bytes())
                self.assertTrue((environment / 'pyvenv.cfg').is_file())
                self.assertTrue((environment / SDK.VENV_PYTHON).is_file())
                if broken_metadata:
                    # Version alone would miss this incomplete installer module.
                    self.assertIn(b'pip ', original([environment / SDK.VENV_PYTHON, '-I', '-B', '-m', 'pip', '--version']).stdout)
                with self.assertRaises(subprocess.CalledProcessError):
                    original([environment / SDK.VENV_PYTHON, '-I', '-B', '-m', 'pip', '--isolated', 'install', '--help'])
                # Lose the process during partial quarantine or rebootstrap.
                if broken_metadata:
                    publish = SDK.STORE.publish_new
                    def interrupted_move(source, target):
                        publish(source, target)
                        if any(part.startswith('.incomplete-pip-') for part in Path(target).parts):
                            raise RuntimeError('interrupted pip quarantine')
                    with patch.object(SDK.STORE, 'publish_new', side_effect=interrupted_move):
                        with self.assertRaisesRegex(RuntimeError, 'interrupted pip quarantine'):
                            self.prepare()
                    self.assertTrue(list(environment.glob('.incomplete-pip-*')))
                else:
                    def interrupted_rebootstrap(argv):
                        if 'venv' in argv:
                            original([*argv, '--without-pip'])
                            raise subprocess.CalledProcessError(1, argv)
                        return original(argv)
                    with patch.object(SDK, 'run', side_effect=interrupted_rebootstrap):
                        with self.assertRaises(subprocess.CalledProcessError):
                            self.prepare()
                self.assertFalse((directory / 'complete.json').exists())
                def no_acquisition(argv):
                    if 'install' in argv and '--help' not in argv:
                        raise subprocess.CalledProcessError(1, argv)
                    return original(argv)
                with patch.object(SDK, 'run', side_effect=no_acquisition):
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.prepare()
                self.assertIn(b'pip ', original([environment / SDK.VENV_PYTHON, '-I', '-B', '-m', 'pip', '--version']).stdout)
                self.assertEqual((environment.stat().st_ino, (directory / SDK.INTENT).read_bytes(), self.catalog.read_bytes()), evidence)
                self.assertEqual(intent, self.intent())
                self.assertFalse((directory / 'complete.json').exists())
                if broken_metadata:
                    archived = list(environment.glob('.incomplete-pip-*/lib/python*/site-packages/pip/_internal/commands/install.py'))
                    self.assertEqual([broken_source], [path.read_bytes() for path in archived])
                # A subsequent retry observes the repaired pip instead of rebuilding it.
                def no_rebuild(argv):
                    self.assertNotIn('venv', argv)
                    return no_acquisition(argv)
                with patch.object(SDK, 'run', side_effect=no_rebuild):
                    with self.assertRaises(subprocess.CalledProcessError):
                        self.prepare()
                shutil.rmtree(directory)  # Only this disposable fixture's SDK.

    @unittest.skipUnless(os.environ.get('VINCULA_TEST_WHEELHOUSE'), 'Private wheelhouse required for real SDK qualification')
    def test_real_sdk_controller_only_stdio_current_source_and_exact_retry(self):
        original = SDK.run
        def interrupted(argv):
            if 'venv' in argv:
                original([*argv, '--without-pip'])
                raise subprocess.CalledProcessError(1, argv)
            return original(argv)
        with patch.object(SDK, 'run', side_effect=interrupted):
            with self.assertRaises(subprocess.CalledProcessError):
                self.prepare()
        original_intent = self.intent()
        original_environment = SDK.storage(self.account) / original_intent['environment']
        original_inode = original_environment.stat().st_ino
        def offline(argv):
            if 'install' in argv and '--help' not in argv:
                environment = Path(argv[0]).parent.parent
                (environment / 'pip.conf').write_text('[global]\ntarget = ' + str(self.base / 'foreign-pip-target') + '\n')
                config_command = [str(argv[0]), '-I', '-B', '-m', 'pip', '--isolated', 'config', 'list']
                unsafe = subprocess.run(config_command, env={'HOME': str(self.home), 'PATH': '/usr/bin:/bin'},
                                        capture_output=True, check=True)
                self.assertIn(str(self.base / 'foreign-pip-target').encode(), unsafe.stdout)
                self.assertNotIn(str(self.base / 'foreign-pip-target').encode(), original(config_command).stdout)
                argv = [*argv, '--no-index', '--find-links', os.environ['VINCULA_TEST_WHEELHOUSE']]
            return original(argv)
        with patch.object(SDK, 'run', side_effect=offline):
            result = self.prepare()
        self.assertEqual(original_intent, self.intent())
        self.assertEqual(original_inode, original_environment.stat().st_ino)
        self.assertFalse((self.base / 'foreign-pip-target').exists())
        self.assertTrue(result['sdk_ready'])
        self.assertFalse(result['ready'])
        self.assertFalse(result['stdio_verified'])
        self.assertFalse((self.home / '.local/share/vincula-jobs').exists())
        directory = SDK.storage(self.account)
        intent = self.intent()
        env = directory / intent['environment']
        evidence = {name: ((directory / name).read_bytes(), (directory / name).stat().st_ino)
                    for name in ('intent.json', 'complete.json')}
        with patch.object(SDK, 'run', side_effect=lambda argv: self.fail('No pip install on retry') if 'install' in argv else original(argv)):
            self.assertTrue(self.prepare()['sdk_ready'])
        self.assertEqual(evidence, {name: ((directory / name).read_bytes(), (directory / name).stat().st_ino) for name in evidence})
        # A completed SDK is observed, never silently repaired by bootstrap.
        pip_main = next(env.glob('lib/python*/site-packages/pip/__main__.py'))
        pip_source = pip_main.read_bytes()
        broken_pip = b"raise RuntimeError('completed SDK pip changed')\n"
        pip_main.write_bytes(broken_pip)
        def no_repair(argv):
            self.assertNotIn('venv', argv)
            self.assertNotIn('install', argv)
            return original(argv)
        try:
            with patch.object(SDK, 'run', side_effect=no_repair):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.prepare()
            self.assertEqual(broken_pip, pip_main.read_bytes())
            self.assertEqual(evidence, {name: ((directory / name).read_bytes(), (directory / name).stat().st_ino) for name in evidence})
        finally:
            pip_main.write_bytes(pip_source)  # Restore only this private fixture.
        # Exercise the extracted payload under -I, with no checkout in sys.path.
        client_code = '''import asyncio,json,sys
from mcp import Client,StdioServerParameters
async def test():
 p=StdioServerParameters(command=sys.argv[1],args=['-I','-B',sys.argv[2]],env={'HOME':sys.argv[3],'PATH':'/usr/bin:/bin','VINCULA_NODE_REGISTRY':sys.argv[4]})
 async with Client(p) as c:
  tools={tool.name for tool in (await c.list_tools()).tools}
  assert {'list_nodes','get_discovery_info','preview_execution_plan'} <= tools,tools
  r=await c.call_tool('list_nodes',{})
  assert not r.is_error,r
  assert sys.argv[5] in str(r.structured_content),r
  discovery=await c.call_tool('get_discovery_info',{})
  assert not discovery.is_error,discovery
  d=json.load(open(sys.argv[4]));d['nodes'].append({'id':sys.argv[6],'family':'linux','label':'Remote fixture',
   'ssh':{'host':'127.0.0.1','port':65535,'user':'fixture','identity_file':sys.argv[3]+'/absent.pub','known_hosts_file':sys.argv[3]+'/absent-hosts'}})
  with open(sys.argv[4],'w') as f:json.dump(d,f)
  r=await c.call_tool('list_nodes',{})
  assert sys.argv[6] in str(r.structured_content),r
asyncio.run(test())
'''
        child = subprocess.run([str(env / 'bin/python'), '-I', '-B', '-c', client_code, str(env / 'bin/python'),
            str(self.source / 'agent/mcp_entrypoint.py'), str(self.home), str(self.catalog), self.local, str(uuid4())],
            capture_output=True, timeout=60, cwd=self.base)
        self.assertEqual(0, child.returncode, child.stderr.decode())
        # Current package source may advance while requirements remain identical.
        changed = self.source / 'agent/mcp_entrypoint.py'
        changed.write_bytes(changed.read_bytes() + b'\n# source-only update\n')
        self.manifest['files']['agent/mcp_entrypoint.py'] = {'sha256': sha256(changed.read_bytes()).hexdigest(), 'bytes': changed.stat().st_size}
        self.pin = self.write_manifest()
        with patch.object(SDK.os, 'execve') as execute:
            SDK.serve(self.source, self.pin, _account=self.account)
        self.assertEqual(str(changed), execute.call_args.args[1][-1])
        self.assertEqual(str(self.catalog), execute.call_args.args[2]['VINCULA_NODE_REGISTRY'])
        self.assertEqual(evidence, {name: ((directory / name).read_bytes(), (directory / name).stat().st_ino) for name in evidence})
        # Changed dependencies fail before any new installation or receipt write.
        requirements = self.source / 'agent/requirements.txt'
        requirements.write_bytes(requirements.read_bytes() + b'\n# changed requirements contract\n')
        self.manifest['files']['agent/requirements.txt'] = {'sha256': sha256(requirements.read_bytes()).hexdigest(),
                                                           'bytes': requirements.stat().st_size}
        changed_manifest = self.write_manifest()
        with patch.object(SDK, 'run', side_effect=AssertionError('Never install from serve')):
            with self.assertRaisesRegex(ValueError, 'dependencies differ'):
                SDK.serve(self.source, changed_manifest, _account=self.account)
        # Same version receipt cannot conceal an incompatible installed MCP SDK.
        metadata = next(env.glob('lib/python*/site-packages/mcp-*.dist-info/METADATA'))
        metadata.write_text(metadata.read_text().replace('Version: 2.3.0', 'Version: 2.2.0', 1))
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            SDK.qualified(env)
        self.assertEqual(evidence, {name: ((directory / name).read_bytes(), (directory / name).stat().st_ino) for name in evidence})

    @unittest.skipUnless(os.environ.get('VINCULA_TEST_WHEELHOUSE'), 'Private wheelhouse required for real SDK qualification')
    def test_real_local_setup_worker_ask_full_and_running_job_survive_retry(self):
        original = SDK.run
        def offline(argv):
            if 'install' in argv and '--help' not in argv:
                environment = Path(argv[0]).parent.parent
                (environment / 'pip.conf').write_text('[global]\ntarget = ' + str(self.base / 'foreign-pip-target') + '\n')
                config_command = [str(argv[0]), '-I', '-B', '-m', 'pip', '--isolated', 'config', 'list']
                unsafe = subprocess.run(config_command, env={'HOME': str(self.home), 'PATH': '/usr/bin:/bin'},
                                        capture_output=True, check=True)
                self.assertIn(str(self.base / 'foreign-pip-target').encode(), unsafe.stdout)
                self.assertNotIn(str(self.base / 'foreign-pip-target').encode(), original(config_command).stdout)
                argv = [*argv, '--no-index', '--find-links', os.environ['VINCULA_TEST_WHEELHOUSE']]
            return original(argv)
        client_code = r'''import asyncio,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4
from mcp import Client,StdioServerParameters
source,home,catalog,pin,profile=sys.argv[1:]
sys.path.insert(0,str(Path(source)/'agent'))
import controller_sdk as sdk
root=Path(home)/'.local/share/vincula-jobs'
env={'HOME':home,'PATH':'/usr/bin:/bin','VINCULA_NODE_REGISTRY':catalog}
node=json.load(open(catalog))['local']
account=SimpleNamespace(pw_dir=home,pw_uid=os.getuid(),pw_name='sdk-fixture')
def snapshot():
 with sqlite3.connect(root/'jobs.sqlite3') as db:
  policy=db.execute('SELECT mode FROM policy').fetchone()
  state=db.execute('SELECT state_id FROM resource_identity WHERE id=1').fetchone()
 return (Path(catalog).read_bytes(),Path(catalog).stat().st_ino,(root/'jobs.sqlite3').stat().st_ino,
         {p.name:p.stat().st_ino for p in root.glob('*.py')},policy,state)
async def test():
 p=StdioServerParameters(command=sys.executable,args=['-I','-B',str(Path(source)/'agent/mcp_entrypoint.py')],env=env)
 async with Client(p) as c:
  async def call(tool,**fields):
   r=await c.call_tool(tool,dict(node_id=node,**fields));assert not r.is_error,r;return r.structured_content
  request={'job_id':str(uuid4()),'argv':[sys.executable,'-c',"import time,sys; print('FOREIGN_RUNNING',flush=True); time.sleep(4); sys.exit(7)"]}
  result=await call('execute_process',**request)
  if profile=='ask':
   assert result['state']=='pending',result
   await asyncio.sleep(.2)
   assert (await call('read_process',job_id=request['job_id']))['state']=='pending'
   subprocess.run([sys.executable,'-I','-B',str(root/'jobs.py'),'approve',request['job_id'],'--sha256',result['manifest']['sha256']],env=env,check=True,capture_output=True)
  deadline=time.monotonic()+15
  while True:
   result=await call('read_process',job_id=request['job_id'])
   if 'FOREIGN_RUNNING' in result['stdout']['text']:break
   assert time.monotonic()<deadline,result
   await asyncio.sleep(.05)
  before=snapshot()
  assert sdk.prepare_sdk(Path(source),pin,Path(catalog),_account=account)['sdk_ready']
  assert snapshot()==before
  result=await call('read_process',job_id=request['job_id'])
  assert result['state']=='running',result
  while result['state']!='completed':
   assert time.monotonic()<deadline,result
   await asyncio.sleep(.05)
   result=await call('read_process',job_id=request['job_id'])
  assert result['exit_code']==7,result
  assert snapshot()==before
asyncio.run(test())
'''
        for profile in ('full', 'ask'):
            with self.subTest(profile=profile):
                self.home = self.base / ('worker-' + profile)
                self.home.mkdir(mode=0o700)
                self.account = SimpleNamespace(pw_dir=str(self.home), pw_uid=os.getuid(), pw_name='sdk-fixture')
                self.catalog = self.home / '.config/vincula/nodes.json'
                root = self.home / '.local/share/vincula-jobs'
                environment = {'HOME': str(self.home), 'PATH': '/usr/bin:/bin'}
                result = subprocess.run(['/usr/bin/python3', '-I', '-B', str(self.source / 'agent/local_setup.py'),
                    '--profile', profile, '--state-root', str(root), '--catalog', str(self.catalog)],
                    env=environment, capture_output=True, check=True, timeout=60)
                self.assertEqual(27, json.loads(result.stdout)['helpers_prepared'])
                with patch.object(SDK, 'run', side_effect=offline):
                    self.prepare()
                sdkpython = SDK.storage(self.account) / self.intent()['environment'] / 'bin/python'
                worker = subprocess.Popen(['/usr/bin/python3', '-I', '-B', str(root / 'jobs.py'), 'worker'],
                    env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                try:
                    child = subprocess.run([str(sdkpython), '-I', '-B', '-c', client_code, str(self.source),
                        str(self.home), str(self.catalog), self.pin, profile], capture_output=True, timeout=60, cwd=self.base)
                    self.assertEqual(0, child.returncode, child.stderr.decode())
                finally:
                    worker.terminate()
                    worker.communicate(timeout=10)


if __name__ == '__main__':
    unittest.main()
