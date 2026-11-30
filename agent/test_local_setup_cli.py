# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""The actual operator entrypoint, using explicit private fixture targets."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import jobs
import local_setup
import node_access


class LocalSetupCLITests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='vincula-fresh-local-cli-')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.owner = self.base / 'owner'
        local_setup.STORE._directory(self.owner, create=True, private=True)
        self.root, self.catalog = self.owner / 'runtime', self.owner / 'catalog/nodes.json'
        self.data = self.owner / 'data with spaces'
        self.data.mkdir()
        self.script = Path(local_setup.__file__).resolve()

    def call(self, *arguments):
        reply = subprocess.run([sys.executable, '-I', '-B', '-W', 'error', str(self.script),
                                '--state-root', str(self.root), '--catalog', str(self.catalog), *arguments],
                               capture_output=True, timeout=30, cwd=self.owner)
        self.assertEqual(reply.stderr, b'', reply.stderr.decode(errors='replace'))
        value = json.loads(reply.stdout)
        self.assertEqual(reply.returncode, 0 if value['ok'] else 1, value)
        return value

    def test_profile_only_setup_and_same_request_resume_preserve_ids_and_files(self):
        first = self.call('--profile', 'full')
        self.assertTrue(first['ok'], first)
        self.assertFalse(first['ready'])
        files = {path: path.read_bytes() for path in self.owner.rglob('*') if path.is_file()}
        resumed = self.call('--profile', 'full')
        for key in ('operation_id', 'node_id', 'state_id', 'source_sha256'):
            self.assertEqual(resumed[key], first[key])
        self.assertEqual(resumed['owner_configuration'], 'original_target_observed')
        self.assertEqual({path: path.read_bytes() for path in self.owner.rglob('*') if path.is_file()}, files)
        self.assertEqual(len([name for name in jobs.HELPERS if (self.root / name).is_file()]), 27)

    def test_one_ask_choice_and_optional_grants_and_file_optins(self):
        reply = self.call('--profile', 'ask', '--write-grant', 'data', str(self.data),
                          '--file-access', '--copy-metadata', '--endpoint-binding')
        self.assertTrue(reply['ok'], reply)
        with node_access._database(self.root / 'jobs.sqlite3', write=False) as db:
            self.assertEqual(db.execute('SELECT mode FROM policy').fetchone()[0], 'ask')
            self.assertEqual(db.execute('SELECT enabled FROM direct_execution_policy').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT alias,directory,writable FROM file_roots').fetchone()[:],
                             ('data', str(self.data), 1))
            runtime = local_setup.node_owner.runtime_for(self.root)
            observed, _ = node_access._before(runtime, db)
            self.assertTrue(all(observed[name]['enabled'] for name in ('large_file', 'copy_metadata', 'endpoint_binding')))

    def test_existing_catalog_is_not_rewritten_and_runtime_is_not_created(self):
        local_setup.STORE._directory(self.catalog.parent, create=True, private=True)
        self.catalog.write_bytes(b'original unrelated catalog')
        before = {path: path.read_bytes() for path in self.owner.rglob('*') if path.is_file()}
        reply = self.call('--profile', 'full')
        self.assertFalse(reply['ok'])
        self.assertFalse(self.root.exists())
        self.assertFalse((self.root.parent / '.runtime.local-setup').exists())
        self.assertEqual({path: path.read_bytes() for path in self.owner.rglob('*') if path.is_file()}, before)

    def test_missing_profile_requires_one_owner_choice_before_side_effects(self):
        reply = subprocess.run([sys.executable, '-I', '-B', str(self.script),
                                '--state-root', str(self.root), '--catalog', str(self.catalog)],
                               capture_output=True, cwd=self.owner, timeout=15)
        self.assertEqual(reply.returncode, 2)
        self.assertIn(b'--profile', reply.stderr)
        self.assertFalse(self.root.exists())
        self.assertFalse((self.root.parent / '.runtime.local-setup').exists())


if __name__ == '__main__':
    unittest.main()
