# SPDX-License-Identifier: GPL-3.0-or-later

from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest.mock import AsyncMock, patch

from benchmark_cpu import BOUNDS, PASSES
from benchmark_mcp import EXPECTED, check_idle, input_bytes, run_part, verify_parts


class BenchmarkReportTests(unittest.TestCase):
    def test_requires_exact_oracle_and_each_input_once(self):
        reports = []
        hashes = []
        for index, (start, end) in enumerate(BOUNDS):
            raw = input_bytes(index)
            self.assertEqual(len(raw), 262144)
            self.assertEqual(json.loads(raw)["passes"], PASSES)
            hashes.append(sha256(raw).hexdigest())
            reports.append({"parts": [dict(index=index, start=start, end=end, passes=PASSES, primes=EXPECTED[index])],
                            "inputs": [dict(index=index, bytes=len(raw), sha256=hashes[-1])]})
        verify_parts(reports, hashes)
        with self.assertRaises(ValueError):
            verify_parts(reports[:2] + [reports[1]], hashes)
        altered = deepcopy(reports)
        altered[1]["inputs"][0]["sha256"] = hashes[0]
        with self.assertRaises(ValueError):
            verify_parts(altered, hashes)


class BenchmarkTransferTests(unittest.IsolatedAsyncioTestCase):
    async def test_preflight_observes_a_busy_worker_until_it_is_idle(self):
        node = {"node_id": "destination", "label": "PC"}
        idle = {"worker": {"fresh": True}, "claims": [], "job_counts": {}}
        busy = {**idle, "claims": [{"job_id": "other-work"}]}
        with patch("benchmark_mcp.call", new_callable=AsyncMock,
                   side_effect=[RuntimeError("Temporary resource lookup failure"), busy, idle]) as status, \
                patch("benchmark_mcp.asyncio.sleep", new_callable=AsyncMock):
            self.assertEqual(await check_idle(None, [node]), {"destination": idle})
            self.assertEqual(status.await_count, 3)

    async def test_destination_job_waits_for_matching_publication(self):
        published = {"destination": {"state": "completed", "result": {"size": 262144, "sha256": "pin"}}}
        source, destination = {"node_id": "source"}, {"node_id": "destination"}
        copy = (source, destination, 1, "pin", {})
        with patch("benchmark_mcp.call", new_callable=AsyncMock) as transfer, \
                patch("benchmark_mcp.execute", new_callable=AsyncMock, return_value="result") as execute:
            transfer.return_value = {"destination": {"state": "pending", "result": None}}
            with self.assertRaises(RuntimeError):
                await run_part(None, destination, {}, [], {}, 1, copy)
            execute.assert_not_awaited()
            transfer.return_value = published
            self.assertEqual(await run_part(None, destination, {}, [], {}, 1, copy), "result")
            execute.assert_awaited_once()
            self.assertEqual(transfer.await_args.kwargs["expected_sha256"], "pin")
            self.assertEqual(copy[-1]["bytes"], 262144)
