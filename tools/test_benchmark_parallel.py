# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import benchmark_parallel


class OriginalChild:
    def __init__(self, index, events, *, code=0, malformed=False, stuck=False,
                 unkillable=False):
        self.index, self.events = index, events
        self.code, self.malformed = code, malformed
        self.stuck, self.unkillable = stuck, unkillable
        self.returncode = None
        self.killed = False
        self.timeouts = []

    def communicate(self, timeout):
        self.events.append(('communicate', self.index))
        self.timeouts.append(timeout)
        if self.stuck and (not self.killed or self.unkillable):
            raise subprocess.TimeoutExpired('fixture', timeout)
        self.returncode = -9 if self.killed else self.code
        report = dict(parts=[dict(index=self.index)], python='fixture', platform='fixture')
        return (b'not-json' if self.malformed else json.dumps(report).encode()), b''

    def wait(self, timeout):
        self.events.append(('wait', self.index))
        return self.returncode

    def poll(self):
        return self.returncode

    def terminate(self):
        self.events.append(('terminate', self.index))

    def kill(self):
        self.events.append(('kill', self.index))
        self.killed = True


class ParallelBenchmarkTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        # Windows TEMP may use an 8.3 alias; the public runner passes canonical
        # paths to children, so keep the fixture's exact argv oracle canonical.
        self.data = Path(folder.name).resolve(strict=True)
        self.program = self.data / 'fixture.py'
        self.program.write_bytes(b'# never executed\n')
        self.digest = sha256(self.program.read_bytes()).hexdigest()
        self.events, self.children = [], []

    def spawn(self, argv, **kwargs):
        index = len(self.children)
        self.events.append(('spawn', index))
        self.assertEqual(argv, [sys.executable, '-I', '-B', str(self.program),
                               '--data', str(self.data), '--parts', str(index)])
        self.assertEqual(kwargs, dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE))
        child = OriginalChild(index, self.events, **self.behavior.get(index, {}))
        self.children.append(child)
        return child

    def run_fixture(self, behavior=None):
        self.behavior = behavior or {}
        with patch.object(benchmark_parallel.subprocess, 'Popen', self.spawn):
            return benchmark_parallel.run_parallel(self.program, self.data, self.digest)

    def test_launches_three_originals_before_collecting(self):
        report = self.run_fixture()
        self.assertEqual(self.events[:3], [('spawn', 0), ('spawn', 1), ('spawn', 2)])
        self.assertEqual([part['parts'][0]['index'] for part in report['children']], [0, 1, 2])
        self.assertTrue(report['parallel_local'])
        self.assertGreaterEqual(report['parent_cpu_s'], 0)
        self.assertGreaterEqual(report['parent_envelope_wall_s'], report['children_launch_span_s'])
        for index in range(3):
            self.assertEqual(self.events.count(('communicate', index)), 1)
            self.assertEqual(self.events.count(('wait', index)), 1)

    def test_bad_configuration_never_launches(self):
        with patch.object(benchmark_parallel.subprocess, 'Popen') as spawn:
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                benchmark_parallel.run_parallel(self.program, self.data, 'wrong')
            for timeout in (0, -1, float('inf'), float('nan'), True):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    benchmark_parallel.run_parallel(self.program, self.data, self.digest, timeout)
            spawn.assert_not_called()

    def test_children_share_one_deadline(self):
        self.behavior = {}
        with patch.object(benchmark_parallel.subprocess, 'Popen', self.spawn), \
                patch.object(benchmark_parallel.time, 'monotonic',
                             side_effect=(10, 11, 12, 13, 14, 15, 16)):
            benchmark_parallel.run_parallel(self.program, self.data, self.digest, timeout=20)
        self.assertEqual([child.timeouts for child in self.children], [[19], [17], [15]])

    def test_failed_or_invalid_child_collects_remaining_originals(self):
        for behavior, error in ((dict(code=7), RuntimeError),
                                (dict(malformed=True), json.JSONDecodeError)):
            with self.subTest(behavior=behavior):
                self.events, self.children = [], []
                with self.assertRaises(error):
                    self.run_fixture({0: behavior})
                self.assertEqual(len(self.children), 3)
                self.assertNotIn(('terminate', 0), self.events)
                for index in (1, 2):
                    self.assertIn(('terminate', index), self.events)
                    self.assertIn(('wait', index), self.events)

    def test_timeout_kills_original_that_ignores_terminate(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_fixture({0: dict(stuck=True)})
        self.assertIn(('terminate', 0), self.events)
        self.assertIn(('kill', 0), self.events)
        self.assertIn(('wait', 0), self.events)
        self.assertEqual(self.children[0].returncode, -9)
        self.assertEqual(len(self.children), 3)

    def test_spawn_failure_collects_first_original(self):
        self.behavior = {}
        def spawn(argv, **kwargs):
            if self.children:
                raise OSError('fixture spawn failed')
            return self.spawn(argv, **kwargs)
        with patch.object(benchmark_parallel.subprocess, 'Popen', spawn):
            with self.assertRaisesRegex(OSError, 'fixture spawn failed'):
                benchmark_parallel.run_parallel(self.program, self.data, self.digest)
        self.assertIn(('terminate', 0), self.events)
        self.assertIn(('wait', 0), self.events)
        self.assertEqual(len(self.children), 1)

    def test_unconfirmed_cleanup_reports_original_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'cleanup is unconfirmed.*TimeoutExpired') as raised:
            self.run_fixture({0: dict(stuck=True, unkillable=True)})
        self.assertIsInstance(raised.exception.__cause__, subprocess.TimeoutExpired)
        for index in (1, 2):
            self.assertIn(('wait', index), self.events)


if __name__ == '__main__':
    unittest.main()
