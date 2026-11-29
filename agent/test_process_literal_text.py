# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise the pinned SDK's input parsing, without jobs, SSH or native programs."""

import inspect
import unittest
from unittest.mock import patch
from uuid import uuid4

from mcp import Client
from mcp.server.mcpserver.utilities.func_metadata import func_metadata
from pydantic import ValidationError

import server


LITERAL_TEXT = (
    '{"enabled":true,"data":[1,null]}',
    '[1,"two",null]',
    "42",
    "3.25",
    "true",
    "false",
    "null",
    '"quoted text"',
    '{"message":"caffè 🙂"}',
    " \nnull\t ",
    " \t{\"a\": 1}\n",
    "ordinary text",
    "",
)
NON_TEXT = ({"a": 1}, [1, 2], 42, 3.25, True, False)
TEXT_FIELDS = ("stdin_text", "cwd")


def arguments(**values):
    return {"node_id": "ubuntu", "job_id": str(uuid4()), "argv": ["unlaunched-program"], **values}


def previous_input_schema():
    """The original public signature, including its two nullable string fields."""
    def original_signature():
        pass

    original_signature.__name__ = server.execute_process.__name__
    signature = inspect.signature(server.execute_process)
    parameters = [parameter.replace(annotation=str | None) if parameter.name in TEXT_FIELDS else parameter
                  for parameter in signature.parameters.values()]
    original_signature.__signature__ = signature.replace(parameters=parameters)
    return func_metadata(original_signature).arg_model.model_json_schema()


class LiteralTextMetadataTests(unittest.TestCase):
    def setUp(self):
        self.metadata = func_metadata(server.execute_process)

    def test_json_and_other_literal_strings_are_not_preparsed_or_rewritten(self):
        for field in TEXT_FIELDS:
            for value in LITERAL_TEXT:
                with self.subTest(field=field, value=value):
                    request = arguments(**{field: value})
                    self.assertEqual(self.metadata.pre_parse_json(request)[field], value)
                    validated = self.metadata.validate_arguments(request)
                    self.assertIs(type(validated[field]), str)
                    self.assertEqual(validated[field], value)

    def test_real_null_and_omitted_defaults_remain_none(self):
        omitted = self.metadata.validate_arguments(arguments())
        for field in TEXT_FIELDS:
            with self.subTest(field=field):
                self.assertIsNone(omitted[field])
                self.assertIsNone(self.metadata.validate_arguments(arguments(**{field: None}))[field])

    def test_real_non_text_values_are_rejected(self):
        for field in TEXT_FIELDS:
            for value in NON_TEXT:
                with self.subTest(field=field, value=value):
                    request = arguments(**{field: value})
                    with self.assertRaises(ValidationError):
                        self.metadata.validate_arguments(request)

    def test_published_nullable_schema_and_defaults_are_unchanged(self):
        expected = previous_input_schema()
        actual = self.metadata.arg_model.model_json_schema()
        self.assertEqual(actual, expected)
        for field in TEXT_FIELDS:
            self.assertEqual(actual["properties"][field]["anyOf"], [{"type": "string"}, {"type": "null"}])
            self.assertIsNone(actual["properties"][field]["default"])


class LiteralTextClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # This is a real SDK client/server memory transport; only the final
        # destination handler is replaced, before it could open a job database.
        self.calls = []
        self.handler = patch.object(server, "destination_process", side_effect=self.destination)
        self.handler.start()
        self.addCleanup(self.handler.stop)
        guard = patch.object(server, "destination_request", side_effect=AssertionError("No destination I/O"))
        guard.start()
        self.addCleanup(guard.stop)

    def destination(self, node_id, operation, **fields):
        self.calls.append((node_id, operation, fields))
        return {"id": fields["job_id"], "program": "@process", "state": "pending", "exit_code": None,
                "created": 1.0, "finished": None,
                "stdout": {"text": "", "truncated": False}, "stderr": {"text": "", "truncated": False},
                "manifest": {"original": {key: fields[key] for key in
                             ("argv", "cwd", "env", "stdin_text", "timeout_seconds")}}, "outcome": None}

    async def test_registered_tool_roundtrip_keeps_literal_values_and_rejects_other_types(self):
        async with Client(server.mcp) as client:
            tools = {tool.name: tool for tool in (await client.list_tools()).tools}
            self.assertEqual(tools["execute_process"].input_schema, previous_input_schema())
            for field in TEXT_FIELDS:
                for value in (*LITERAL_TEXT, None):
                    with self.subTest(field=field, value=value):
                        reply = await client.call_tool("execute_process", arguments(**{field: value}))
                        self.assertFalse(reply.is_error, reply.content)
                        self.assertEqual(self.calls[-1][2][field], value)
                        self.assertEqual(reply.structured_content["manifest"]["original"][field], value)
                for value in NON_TEXT:
                    with self.subTest(field=field, value=value):
                        count = len(self.calls)
                        reply = await client.call_tool("execute_process", arguments(**{field: value}))
                        self.assertTrue(reply.is_error, reply.content)
                        self.assertEqual(len(self.calls), count)
            omitted = await client.call_tool("execute_process", arguments())
            self.assertFalse(omitted.is_error, omitted.content)
            for field in TEXT_FIELDS:
                self.assertIsNone(self.calls[-1][2][field])
                self.assertIsNone(omitted.structured_content["manifest"]["original"][field])


if __name__ == "__main__":
    unittest.main()
