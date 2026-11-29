# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise the optional Discovery inspection through the actual MCP SDK."""

import unittest
from unittest.mock import patch
from uuid import uuid4

from mcp import Client

import node_registry
import server


class DiscoveryMCPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.local_id = str(uuid4())
        self.registry = node_registry.Registry(self.local_id, [
            node_registry.Node(self.local_id, "Test origin", "linux"),
        ])
        self.selection = patch.object(server, "registry", return_value=self.registry)
        self.selection.start()
        self.addCleanup(self.selection.stop)
        for name in ("destination_request", "destination_process"):
            guard = patch.object(server, name, side_effect=AssertionError("No destination operation"))
            guard.start()
            self.addCleanup(guard.stop)

    def result(self, status):
        return {"bridge_schema_version": 1, "status": status,
                "origin_node_id": self.local_id, "discovery_schema_version": None,
                "peers": [], "core_authorization": "unobserved", "core_policy": "unchanged",
                "observed_address_is_ssh_endpoint": False, "reason": "not_installed"}

    async def test_optional_inspection_is_read_only_and_has_no_command_or_path_arguments(self):
        expected = self.result("unavailable")
        with patch.object(server.discovery_bridge, "inspect_discovery", return_value=expected) as inspect:
            async with Client(server.mcp) as client:
                tools = {tool.name: tool for tool in (await client.list_tools()).tools}
                tool = tools["get_discovery_info"]
                self.assertTrue(tool.annotations.read_only_hint)
                self.assertFalse(tool.annotations.destructive_hint)
                self.assertEqual(tool.input_schema.get("properties", {}), {})
                self.assertLessEqual({"execute_process", "list_nodes", "get_node_resources"}, set(tools))
                reply = await client.call_tool("get_discovery_info", {})
                self.assertFalse(reply.is_error, reply.content)
                self.assertEqual(reply.structured_content, expected)
        inspect.assert_called_once_with(self.registry)

    async def test_future_metadata_and_unsupported_provider_remain_structured_results(self):
        for status in ("available", "unsupported", "invalid"):
            expected = {**self.result(status), "future_optional_metadata": {"revision": 2}}
            with self.subTest(status=status), \
                    patch.object(server.discovery_bridge, "inspect_discovery", return_value=expected) as inspect:
                async with Client(server.mcp) as client:
                    reply = await client.call_tool("get_discovery_info", {})
                    self.assertFalse(reply.is_error, reply.content)
                    self.assertEqual(reply.structured_content, expected)
                inspect.assert_called_once_with(self.registry)


if __name__ == "__main__":
    unittest.main()
