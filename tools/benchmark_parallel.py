# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the pinned CPU fixture's three parts as local CLI children, without MCP."""

import argparse
from hashlib import sha256
import json
import math
from pathlib import Path
import subprocess
import sys
import time


def _signal_pending(children, action):
    for child in children:
        try:
            if child.poll() is None:
                getattr(child, action)()
        except OSError:
            pass  # A process may exit concurrently; collection still must succeed.


def _cleanup(children):
    pending = list(children)
    for action in ('terminate', 'kill'):
        _signal_pending(pending, action)
        deadline = time.monotonic() + 2.0
        remaining = []
        for child in pending:
            try:
                child.communicate(timeout=max(.001, deadline - time.monotonic()))
                child.wait(timeout=max(.001, deadline - time.monotonic()))
            except (OSError, subprocess.TimeoutExpired):
                remaining.append(child)
        pending = remaining
        if not pending:
            return
    raise RuntimeError('Original benchmark child cleanup is unconfirmed.')


def _decode_report(part, output, errors, code):
    if code != 0 or errors:
        raise RuntimeError(f'Original benchmark child {part} failed: exit {code}; '
                           f'stderr={errors[-1024:]!r}')
    lines = output.decode('utf-8').splitlines()
    if len(lines) != 1:
        raise ValueError('Expected one benchmark JSON line per child.')
    report = json.loads(lines[0])
    if (not isinstance(report, dict) or len(report.get('parts', [])) != 1
            or report['parts'][0].get('index') != part):
        raise ValueError('Child report does not match its benchmark part.')
    return report


def run_parallel(program, data, expected_sha256, timeout=120.0):
    if (type(timeout) not in (int, float) or not math.isfinite(timeout)
            or timeout <= 0):
        raise ValueError('Timeout must be a positive finite number.')
    program, data = Path(program).resolve(strict=True), Path(data).resolve(strict=True)
    if not program.is_file() or not data.is_dir():
        raise ValueError('Use a benchmark program file and an input directory.')
    if sha256(program.read_bytes()).hexdigest() != expected_sha256:
        raise ValueError('Benchmark program SHA-256 does not match.')
    began, cpu_began = time.perf_counter(), time.process_time()
    deadline = time.monotonic() + timeout
    pending, reports = [], []
    try:
        for part in range(3):
            pending.append(subprocess.Popen(
                [sys.executable, '-I', '-B', str(program), '--data', str(data),
                 '--parts', str(part)], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        launch_span = time.perf_counter() - began
        for part, child in enumerate(list(pending)):
            output, errors = child.communicate(timeout=max(.001, deadline - time.monotonic()))
            code = child.wait(timeout=max(.001, deadline - time.monotonic()))
            pending.remove(child)
            reports.append(_decode_report(part, output, errors, code))
        return {
            'parallel_local': True, 'children': reports,
            'parent_cpu_s': time.process_time() - cpu_began,
            'parent_envelope_wall_s': time.perf_counter() - began,
            'children_launch_span_s': launch_span,
            'python': reports[0]['python'], 'platform': reports[0]['platform'],
        }
    except BaseException as error:
        try:
            _cleanup(pending)
        except RuntimeError as cleanup_error:
            raise RuntimeError(f'{cleanup_error} Original failure: '
                               f'{type(error).__name__}: {error}') from error
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--program', type=Path, required=True)
    parser.add_argument('--data', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--timeout', type=float, default=120.0)
    args = parser.parse_args()
    print(json.dumps(run_parallel(args.program, args.data, args.expected_sha256,
                                  args.timeout), separators=(',', ':')), flush=True)


if __name__ == '__main__':
    main()
