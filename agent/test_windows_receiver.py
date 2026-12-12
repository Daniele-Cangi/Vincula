# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic, sleep
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import receiver_bootstrap
import windows_receiver
import transfer_wire
import wire_framing


@unittest.skipUnless(sys.platform == "win32", "Native Windows command prompt and PowerShell")
class WindowsReceiverTests(unittest.TestCase):
    def test_forced_command_preserves_raw_stdio_and_the_original_request(self):
        import win32api

        with TemporaryDirectory(prefix="Vincula Core Receiver ") as directory:
            root = Path(directory).resolve()
            worker = root / "Local & owner's files" / "Vincula-Jobs"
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
                "command = os.environ.get('SSH_ORIGINAL_COMMAND')\n"
                "source, output = sys.stdin.buffer, sys.stdout.buffer\n"
                "assert ('--windows-transfer-envelope' in sys.argv) == (os.environ.get('TEST_TRANSFER_IN_CORE') == '1')\n"
                "if command == 'vincula-core-withdraw-v1':\n"
                "    assert sys.argv[6] == '--key-binding' and len(sys.argv[7]) == 36\n"
                "elif command == 'vincula-core-desktop-v1':\n"
                "    for _ in range(2):\n"
                "        header = source.read(9)\n"
                "        output.write(header + source.read(int(header[:8], 16)))\n"
                "        output.flush()\n"
                "    raise SystemExit(0)\n"
                "elif command == 'vincula-core-transfer-v1':\n"
                "    if '--windows-transfer-envelope' in sys.argv:\n"
                "        header = source.read(9)\n"
                "        output.write(source.read(int(header[:8], 16)))\n"
                "        raise SystemExit(0)\n"
                "elif command != 'vincula-core-json-v1':\n"
                "    raise SystemExit(19)\n"
                "output.write(source.read())\n", encoding="utf-8")
            with patch.object(windows_receiver.jobs, "ROOT", worker):
                command = windows_receiver.forced_command(catalog, state_id)
                binding = str(uuid4())
                bound = windows_receiver.forced_command(catalog, state_id, binding)
                compact = windows_receiver.forced_command(catalog, state_id, binding, compact_literals=True)
                legacy = windows_receiver.forced_command(catalog, state_id, binding, binary=False)
                framed = windows_receiver.forced_command(catalog, state_id, binding, stream=False)
                first_stream = windows_receiver.forced_command(catalog, state_id, binding, transfer_in_core=True)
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
                    (framed, "vincula-core-desktop-v1", 19, b""),
                    (bound, "echo outside-core", 19, b""),
                    (compact, "vincula-core-json-v1", 0, packet),
                    (compact, "echo outside-core", 19, b"")):
                with self.subTest(requested=requested):
                    self.assertLess(len(launcher), 8192)
                    result = subprocess.run([str(shell), "/D", "/S", "/C", launcher], input=packet,
                        capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW,
                        env={**os.environ, "SSH_ORIGINAL_COMMAND": requested})
                    self.assertEqual((result.returncode, result.stdout), (code, output), result.stderr)
            data = bytes(range(256)) * (transfer_wire.BLOCK_BYTES // 256)
            frame = transfer_wire.pack({"action": "large-files", "expected_core_state_id": state_id}, data)
            packet = transfer_wire.transport_packet(frame, "windows", core_bound=True)
            for launcher, flag in ((bound, "0"), (compact, "0"), (framed, "0"), (first_stream, "1")):
                result = subprocess.run([str(shell), "/D", "/S", "/C", launcher], input=packet,
                    capture_output=True, timeout=20, creationflags=subprocess.CREATE_NO_WINDOW,
                    env={**os.environ, "SSH_ORIGINAL_COMMAND": "vincula-core-transfer-v1", "TEST_TRANSFER_IN_CORE": flag})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout == frame, "The Windows launcher must forward the exact binary frame")

            path = root / "desktop-stdout.bin"
            with path.open("wb") as target, path.open("rb") as observed:
                with subprocess.Popen([str(shell), "/D", "/S", "/C", bound], stdin=subprocess.PIPE, stdout=target,
                                      stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW,
                                      env={**os.environ, "SSH_ORIGINAL_COMMAND": "vincula-core-desktop-v1"}) as process:
                    try:
                        for frame in (b"00000004\ninit", b"00000005\nreply"):
                            process.stdin.write(frame)
                            process.stdin.flush()
                            deadline = monotonic() + 8
                            received = bytearray()
                            while len(received) < len(frame) and monotonic() < deadline:
                                received.extend(observed.read(len(frame) - len(received)))
                                if len(received) < len(frame):
                                    sleep(.03)
                            self.assertEqual(received, frame)
                            self.assertFalse(process.stdin.closed)
                        self.assertEqual(process.wait(timeout=8), 0)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=5)

    def test_long_receiver_paths_choose_an_accepted_compact_authorization(self):
        base = Path.cwd() / ("receiver " + "x" * 100) / ("owner's folder " + "y" * 55)
        controller, state_id, binding = (str(uuid4()) for _ in range(3))
        public = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32)).decode()
        with patch.object(windows_receiver.jobs, "ROOT", base / "Vincula-Jobs"):
            catalog = base / "nodes.json"
            default = receiver_bootstrap.key_entry(catalog, state_id, public, binding, compact_literals=False)
            limit = windows_receiver.node_ssh.AUTHORIZED_KEY_LINE_LIMIT
            self.assertGreater(len(default.line(controller)), limit)
            short = receiver_bootstrap.key_entry(catalog, state_id, public, binding)
            self.assertLessEqual(len(short.line(controller)), limit)
            self.assertEqual(short, receiver_bootstrap.key_entry(catalog, state_id, public, binding, compact_literals=True))
            self.assertEqual(receiver_bootstrap._current_entry(catalog, state_id, short), short)

    def test_refresh_updates_known_launchers_without_replacing_keys_or_unknown_entries(self):
        storage = windows_receiver.transfer_storage
        ssh = windows_receiver.node_ssh
        with TemporaryDirectory(prefix="Vincula Core Key Upgrade ") as directory:
            base = Path(directory).resolve()
            root = storage._directory(base / "Vincula-Jobs", private=True, create=True)
            catalog = base / "nodes.json"
            state_id = str(uuid4())
            entries, canonical = {}, {}
            variants = ({"binary": False}, {"stream": False}, {"transfer_in_core": True}, {})
            for index, variant in enumerate(variants, start=1):
                controller, binding = str(uuid4()), str(uuid4())
                public = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([index]) * 32).decode()
                with patch.object(windows_receiver.jobs, "ROOT", root):
                    entry = receiver_bootstrap.key_entry(catalog, state_id, public, binding, **variant)
                    canonical[controller] = receiver_bootstrap.key_entry(catalog, state_id, public, binding)
                entries[controller] = entry
            unknown = str(uuid4())
            public = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32)).decode()
            entries[unknown] = canonical[unknown] = ssh.ManagedKey(b'restrict,command="other"', public, str(uuid4()))
            path = root / ssh.KEYS_FILE
            ssh.write_managed_keys(path, None, entries)
            with patch.object(windows_receiver.jobs, "ROOT", root), \
                    patch.object(receiver_bootstrap, "owner_only"), \
                    patch.object(receiver_bootstrap.node_access, "_ancestors"), \
                    patch.object(windows_receiver, "observe_installation", return_value={"state_id": state_id}):
                with self.assertRaisesRegex(ValueError, "state changed"):
                    receiver_bootstrap.refresh_windows_keys(catalog, base, "a" * 64, state_id=str(uuid4()))
                self.assertEqual(ssh.read_managed_keys(path)[1], entries)
                first = receiver_bootstrap.refresh_windows_keys(catalog, base, "a" * 64, state_id=state_id)
                self.assertEqual(first, {"updated": 3, "retained": 1})
                self.assertEqual(ssh.read_managed_keys(path)[1], canonical)
                replay = receiver_bootstrap.refresh_windows_keys(catalog, base, "a" * 64, state_id=state_id)
                self.assertEqual(replay, {"updated": 0, "retained": 1})
