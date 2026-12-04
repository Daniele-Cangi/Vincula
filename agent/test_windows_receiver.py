# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import windows_receiver
import transfer_wire
import wire_framing


@unittest.skipUnless(sys.platform == "win32", "Native Windows command prompt and PowerShell")
class WindowsReceiverTests(unittest.TestCase):
    def test_forced_command_preserves_raw_stdio_and_the_original_request(self):
        import win32api

        with TemporaryDirectory(prefix="Vincula Core Receiver ") as directory:
            root = Path(directory).resolve()
            worker = root / "Local & files" / "Vincula-Jobs"
            worker.mkdir(parents=True)
            catalog = root / "node & status.json"
            state_id = str(uuid4())
            catalog.write_text(state_id, encoding="utf-8")
            (worker / "jobs.py").write_text(
                "import os, sys\n"
                "from pathlib import Path\n"
                "assert sys.argv[1:3] == ['core-stdin', '--catalog']\n"
                "assert sys.argv[4] == '--state-id' and Path(sys.argv[3]).read_text() == sys.argv[5]\n"
                "assert Path(os.environ['LOCALAPPDATA']) == Path(__file__).parent.parent\n"
                "assert sys.argv[5] == " + repr(state_id) + "\n"
                "if os.environ.get('SSH_ORIGINAL_COMMAND') == 'vincula-core-withdraw-v1':\n"
                "    assert sys.argv[6] == '--key-binding' and len(sys.argv[7]) == 36\n"
                "elif os.environ.get('SSH_ORIGINAL_COMMAND') not in ('vincula-core-json-v1', 'vincula-core-transfer-v1'):\n"
                "    raise SystemExit(19)\n"
                "sys.stdout.buffer.write(sys.stdin.buffer.read())\n", encoding="utf-8")
            with patch.object(windows_receiver.jobs, "ROOT", worker):
                command = windows_receiver.forced_command(catalog, state_id)
                binding = str(uuid4())
                bound = windows_receiver.forced_command(catalog, state_id, binding)
                legacy = windows_receiver.forced_command(catalog, state_id, binding, binary=False)
            shell = Path(win32api.GetSystemDirectory()) / "cmd.exe"
            raw = b'{"action":"node-info"}\r\n\x00'
            packet = wire_framing.pack(raw, wire_framing.MAX_WIRE_BYTES)
            for launcher, requested, code, output in (
                    (command, "vincula-core-json-v1", 0, packet),
                    (command, "vincula-core-withdraw-v1", 19, b""),
                    (bound, "vincula-core-json-v1", 0, packet),
                    (bound, "vincula-core-withdraw-v1", 0, packet),
                    (legacy, "vincula-core-json-v1", 0, packet),
                    (legacy, "vincula-core-transfer-v1", 19, b""),
                    (bound, "echo outside-core", 19, b"")):
                with self.subTest(requested=requested):
                    self.assertLess(len(launcher), 8192)
                    result = subprocess.run([str(shell), "/D", "/S", "/C", launcher], input=packet,
                        capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW,
                        env={**os.environ, "SSH_ORIGINAL_COMMAND": requested})
                    self.assertEqual((result.returncode, result.stdout), (code, output), result.stderr)
            data = bytes(range(256)) * (transfer_wire.BLOCK_BYTES // 256)
            frame = transfer_wire.pack({"action": "large-files", "expected_core_state_id": state_id}, data)
            packet = transfer_wire.transport_packet(frame, "windows", core_bound=True)
            result = subprocess.run([str(shell), "/D", "/S", "/C", bound], input=packet,
                capture_output=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW,
                env={**os.environ, "SSH_ORIGINAL_COMMAND": "vincula-core-transfer-v1"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout == frame, "The Windows launcher must forward the exact binary frame")
