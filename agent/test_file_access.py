# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from argparse import Namespace
from hashlib import sha256
import io
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import warnings
from unittest.mock import patch
from uuid import uuid4, uuid5

import jobs


class FileAccessTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows reserved file names")
    def test_windows_reserved_names_without_deprecation_warnings(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            for name in ("CON", "NUL.txt", "sub/COM1", "LPT9"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    jobs.files.components(name)
            self.assertEqual(jobs.files.components("sub/report.txt"), ["sub", "report.txt"])

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        parent = Path(temp.name).resolve()
        self.root = parent / "state"
        self.share = parent / "share"
        self.share.mkdir()
        (self.share / "message.txt").write_text("hello", encoding="utf-8")
        change = patch.multiple(jobs, ROOT=self.root, DATABASE=self.root / "jobs.sqlite3")
        change.start()
        self.addCleanup(change.stop)
        jobs.initialize()
        jobs.operator(Namespace(command="files-grant", alias="shared", directory=str(self.share), write=True))

    def request(self, operation, path, uid=None):
        return jobs.dispatch("files", operation="request", request_id=uid or str(uuid4()),
                             operation_kind=operation, root="shared", relative=path)

    def full(self):
        with jobs.transaction() as db:
            jobs.set_mode(db, "full")

    @unittest.skipUnless(os.name == "nt", "Windows publication owner and inherited DACL")
    def test_published_file_uses_token_user_and_inherits_destination_dacl(self):
        from transfer_storage import _windows_account

        self.full()
        expected = {"size": 5, "sha256": sha256(b"hello").hexdigest()}
        key = self.request("import", "published.txt")["id"]
        payload = Path(jobs.dispatch("files", operation="stage", request_id=key)["path"])
        payload.write_bytes(b"hello")
        self.assertEqual(jobs.dispatch("files", operation="commit", request_id=key, expected=expected), expected)
        security, sid = _windows_account()
        flags = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION

        def metadata(path):
            return security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, flags)

        def dacl(descriptor):
            return security.ConvertSecurityDescriptorToStringSecurityDescriptor(
                descriptor, security.SDDL_REVISION_1, security.DACL_SECURITY_INFORMATION)

        published = metadata(self.share / "published.txt")
        self.assertEqual(security.ConvertSidToStringSid(published.GetSecurityDescriptorOwner()), sid)
        self.assertEqual(dacl(published), dacl(metadata(self.share / "message.txt")))

    def test_scoped_approval_and_snapshot(self):
        key = str(uuid4())
        pending = self.request("read", "message.txt", key)
        self.assertEqual(pending["state"], "pending")
        self.assertIsNone(pending["result"])
        with jobs.transaction() as db:
            jobs.files.decide(db, key, True)
        result = self.request("read", "message.txt", key)
        self.assertEqual(result["result"]["text"], "hello")
        (self.share / "message.txt").write_text("changed")
        self.assertEqual(self.request("read", "message.txt", key), result)
        jobs.operator(Namespace(command="files-revoke", alias="shared"))
        self.assertEqual(jobs.dispatch("files", operation="status", request_id=key)["state"], "denied")

    def test_traversal_symlink_and_readonly_folders(self):
        self.full()
        for name in ("../outside", "/abs", "a/../../b", "C:/file", "sub\\file"):
            with self.assertRaises(ValueError):
                self.request("read", name)
        remote = self.share / "jump"
        try:
            remote.symlink_to(self.share / "message.txt")
        except OSError:
            pass  # Creating a symlink requires additional privileges on some Windows hosts.
        else:
            with self.assertRaisesRegex(ValueError, "Symbolic links"):
                self.request("read", "jump")
        jobs.operator(Namespace(command="files-grant", alias="shared", directory=str(self.share), write=False))
        with self.assertRaisesRegex(ValueError, "not authorized"):
            self.request("import", "new.txt")

    def test_transfer_checksum_and_atomic_non_overwrite(self):
        self.full()
        receipt = {"size": 5, "sha256": sha256(b"hello").hexdigest()}
        key = self.request("import", "new.txt")["id"]
        payload = Path(jobs.dispatch("files", operation="stage", request_id=key)["path"])
        payload.write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "checksum"):
            jobs.dispatch("files", operation="commit", request_id=key, expected=receipt)
        self.assertFalse((self.share / "new.txt").exists())
        payload.write_bytes(b"hello")
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            with jobs.transaction() as db:
                jobs.files.commit(db, self.root, key, receipt)
                raise RuntimeError("interrupted publication response")
        self.assertEqual(jobs.dispatch("files", operation="commit", request_id=key, expected=receipt), receipt)
        jobs.dispatch("files", operation="cleanup", request_id=key)
        self.assertEqual(jobs.dispatch("files", operation="commit", request_id=key, expected=receipt), receipt)
        self.assertEqual((self.share / "new.txt").read_bytes(), b"hello")
        duplicate = self.request("import", "new.txt")["id"]
        with self.assertRaisesRegex(ValueError, "already exists"):
            jobs.dispatch("files", operation="commit", request_id=duplicate, expected=receipt)

    def test_paired_blocks_require_approval_and_repair_an_interrupted_write(self):
        size = jobs.transfer_wire.BLOCK_BYTES
        data = bytes(range(256)) * (size // 256) + b"\x00tail"
        (self.share / "source.bin").write_bytes(data)
        source = self.request("export", "source.bin")["id"]
        target = self.request("import", "received.bin")["id"]
        expected = {"size": len(data), "sha256": sha256(data).hexdigest()}
        state = self.resource_state()
        binding = str(uuid4())

        def metadata(operation, request_id, **fields):
            return jobs.dispatch("files", operation=operation, request_id=request_id, **fields)

        def serve(operation, key, offset, payload=b"", *, expected_state=state):
            request = {"action": "file-stage", "operation": operation, "request_id": key,
                       "expected": expected, "offset": offset, "expected_core_state_id": expected_state}
            output = io.BytesIO()
            with patch.object(jobs, "_bound_controller", return_value=str(uuid4())):
                jobs.core_rpc_serve(io.BytesIO(jobs.transfer_wire.pack(request, payload)), output,
                                    jobs.node_ssh.CORE_TRANSFER_COMMAND, state_id=state, key_binding=binding)
            return jobs.transfer_wire.read(io.BytesIO(output.getvalue()))

        self.assertIn("needs authorization", serve("read", source, 0)[0]["error"])
        self.assertIn("needs authorization", serve("write", target, 0, data[:size])[0]["error"])
        with jobs.transaction() as db:
            for key in (source, target):
                jobs.files.decide(db, key, True)
        self.assertEqual(metadata("prepare-export", source), expected)
        self.assertEqual(metadata("prepare-import", target, expected=expected), expected)
        self.assertIn("state changed", serve("read", source, 0, expected_state=str(uuid4()))[0]["error"])
        self.assertIn("byte range", serve("write", target, size, data[size:])[0]["error"])
        staged = self.root / "file-stage" / target / "payload"
        untouched = self.share / "message.txt"
        staged.unlink()
        os.link(untouched, staged)
        self.assertIn("singly linked", serve("write", target, 0, data[:size])[0]["error"])
        self.assertEqual(untouched.read_bytes(), b"hello")
        staged.unlink()
        self.assertEqual(metadata("prepare-import", target, expected=expected), expected)
        staged.write_bytes(b"partial write")
        first = serve("read", source, 0)[1]
        self.assertEqual(first, data[:size])
        receipt = ({"result": {"size": size}}, b"")
        self.assertEqual(serve("write", target, 0, first), receipt)
        self.assertEqual(serve("write", target, 0, first), receipt)
        self.assertEqual(staged.stat().st_size, size)
        self.assertEqual(serve("write", target, size, serve("read", source, size)[1]),
                         ({"result": {"size": len(data) - size}}, b""))
        with self.assertRaisesRegex(ValueError, "different source receipt"):
            metadata("commit", target, expected=dict(expected, sha256="0" * 64))
        self.assertEqual(metadata("commit", target, expected=expected), expected)
        self.assertEqual(metadata("commit", target, expected=expected), expected)
        self.assertEqual((self.share / "received.bin").read_bytes(), data)
        jobs.operator(Namespace(command="files-revoke", alias="shared"))
        self.assertIn("needs authorization", serve("read", source, 0)[0]["error"])

    def resource_state(self):
        with jobs.transaction(read_only=True) as db:
            return jobs.resource_policy.state_id(db)

    def test_transfer_file_uses_paired_frames_and_original_ids_in_both_directions(self):
        import server
        from node_registry import Node, Route

        self.full()
        base = self.root.parent
        peer_root, peer_share = base / "peer-state", base / "peer-share"
        peer_share.mkdir()
        with patch.multiple(jobs, ROOT=peer_root, DATABASE=peer_root / "jobs.sqlite3"):
            jobs.initialize()
            jobs.operator(Namespace(command="files-grant", alias="shared", directory=str(peer_share), write=True))
            self.full()
            peer_state = self.resource_state()
        local_id, peer_id = str(uuid4()), str(uuid4())
        local = Node(local_id, "Local", "linux")
        peer = Node(peer_id, "Associated", "linux", route=Route("peer", (), core_state_id=peer_state))
        data = b"\xfe\r\n" * 1497
        lose_write_reply = True
        for directory in (self.share, peer_share):
            (directory / "source.bin").write_bytes(data)
            (directory / "empty.bin").write_bytes(b"")

        def remote_json(node, request):
            self.assertEqual(node, peer)
            with patch.multiple(jobs, ROOT=peer_root, DATABASE=peer_root / "jobs.sqlite3"):
                return {"result": jobs.dispatch(**request)}

        def remote_binary(route, family, request, payload, **_):
            nonlocal lose_write_reply
            self.assertEqual(route, peer.route)
            output = io.BytesIO()
            fields = dict(request, expected_core_state_id=peer_state)
            with patch.multiple(jobs, ROOT=peer_root, DATABASE=peer_root / "jobs.sqlite3"):
                jobs.core_rpc_serve(io.BytesIO(jobs.transfer_wire.pack(fields, payload)), output,
                                    jobs.node_ssh.CORE_TRANSFER_COMMAND, state_id=peer_state)
            if request["operation"] == "write" and lose_write_reply:
                lose_write_reply = False
                raise OSError("the first block was written but its reply was lost")
            return jobs.transfer_wire.read(io.BytesIO(output.getvalue()))

        with patch.object(server, "local_node", return_value=local_id), \
                patch.object(server, "registered_node", side_effect={local_id: local, peer_id: peer}.__getitem__), \
                patch.object(server, "remote_request", side_effect=remote_json), \
                patch.object(jobs.transfer_wire, "remote_exchange", side_effect=remote_binary) as blocks, \
                patch.object(server, "sftp_copy", side_effect=AssertionError("Paired transfers must avoid SFTP")):
            for source, target, folder, name, expected_data in (
                (local_id, peer_id, peer_share, "source.bin", data),
                (peer_id, local_id, self.share, "source.bin", data),
                (local_id, peer_id, peer_share, "empty.bin", b""),
            ):
                with self.subTest(source=source, file=name):
                    key = uuid4()
                    origin = server.FileEndpoint(node_id=source, root="shared", path=name)
                    dest = server.FileEndpoint(node_id=target, root="shared", path="copied-" + name)
                    pin = sha256(expected_data).hexdigest() if source == local_id else None
                    if lose_write_reply:
                        with self.assertRaisesRegex(server.ToolError, "Retry with the same transfer ID"):
                            server.transfer_with_lock(key, origin, dest, pin)
                        self.assertFalse((folder / dest.path).exists())
                    result = server.transfer_with_lock(key, origin, dest, pin)
                    self.assertEqual(result.source.id, uuid5(key, "export"))
                    self.assertEqual(result.destination.id, uuid5(key, "import"))
                    self.assertEqual(result.destination.state, "completed")
                    self.assertEqual((folder / dest.path).read_bytes(), expected_data)
                    before = blocks.call_count
                    retry = server.transfer_with_lock(key, origin, dest, pin)
                    self.assertEqual(retry.destination, result.destination)
                    self.assertEqual(blocks.call_count, before)
                    with self.assertRaisesRegex(server.ToolError, "expected content"):
                        server.transfer_with_lock(key, origin, dest, "0" * 64)
                    # A different coordinator has no local transfer journal.
                    # It must still check any completed receiver receipt.
                    with patch.object(jobs.files, "save_plan"), self.assertRaisesRegex(server.ToolError, "requested SHA-256"):
                        server.transfer_with_lock(key, origin, dest, "0" * 64)

            rejected = uuid4()
            origin = server.FileEndpoint(node_id=local_id, root="shared", path="source.bin")
            dest = server.FileEndpoint(node_id=peer_id, root="shared", path="mismatched.bin")
            with self.assertRaisesRegex(server.ToolError, "requested SHA-256"):
                server.transfer_with_lock(rejected, origin, dest, "0" * 64)
            self.assertFalse((peer_share / dest.path).exists())
            self.assertFalse((self.root / "file-stage" / str(uuid5(rejected, "export")) / "payload").exists())
            self.assertEqual([call.args[2]["operation"] for call in blocks.call_args_list], ["write", "write", "read"])

    def test_mixed_transfer_uses_sftp_only_at_the_legacy_endpoint(self):
        import server
        from node_registry import Node, Route

        paired = Node(str(uuid4()), "Paired", "linux", route=Route("paired", (), core_state_id=str(uuid4())))
        legacy = Node(str(uuid4()), "Legacy", "linux", route=Route("legacy", ()))
        data = b"fixture file\x00"
        expected = {"size": len(data), "sha256": sha256(data).hexdigest()}
        stage = {"path": "/test/payload", **expected}

        def copy(node, remote, path, sending):
            self.assertEqual(node, legacy)
            self.assertEqual(remote, stage["path"])
            if sending:
                self.assertEqual(path.read_bytes(), data)
            else:
                path.write_bytes(data)

        for source, target in ((paired, legacy), (legacy, paired)):
            with self.subTest(source=source.label), patch.object(server, "local_node", return_value=str(uuid4())), \
                    patch.object(server, "sftp_copy", side_effect=copy) as sftp, \
                    patch.object(server, "file_request", return_value=stage) as metadata, \
                    patch.object(server, "file_stage_block", return_value=data) as block:
                source_id, target_id = uuid4(), uuid4()
                self.assertEqual(server.copy_paired_stages(source, target, source_id, target_id), expected)
                self.assertEqual(sftp.call_count, 1)
                if source == paired:
                    metadata.assert_any_call(paired.node_id, "prepare-export", source_id)
                    block.assert_called_once_with(paired, source_id, 0, expected)
                else:
                    metadata.assert_any_call(paired.node_id, "prepare-import", target_id, expected=expected)
                    block.assert_called_once_with(paired, target_id, 0, expected, payload=data)
                sftp.reset_mock()
                block.reset_mock()
                # An earlier receiver can ignore the optional source pin.
                with self.assertRaisesRegex(ValueError, "requested SHA-256"):
                    server.copy_paired_stages(source, target, source_id, target_id, "0" * 64)
                sftp.assert_not_called()
                block.assert_not_called()

    def test_read_pages_keep_utf8_characters_intact(self):
        self.full()
        text = "a" * (jobs.files.READ_SIZE - 1) + "éx"
        (self.share / "message.txt").write_text(text, encoding="utf-8")
        first = self.request("read", "message.txt")["result"]
        second = jobs.dispatch("files", operation="request", request_id=str(uuid4()),
                               operation_kind="read", root="shared", relative="message.txt",
                               offset=first["next_offset"])["result"]
        self.assertEqual(first["text"] + second["text"], text)

    def test_switch_to_ask_freezes_unconsumed_automatic_approval(self):
        self.full()
        key = self.request("export", "message.txt")["id"]
        with jobs.transaction() as db:
            jobs.set_mode(db, "ask")
        with self.assertRaisesRegex(ValueError, "needs authorization"):
            jobs.dispatch("files", operation="stage", request_id=key)

    def test_switch_to_ask_does_not_reopen_completed_export(self):
        self.full()
        key = self.request("export", "message.txt")["id"]
        jobs.dispatch("files", operation="stage", request_id=key)
        jobs.dispatch("files", operation="cleanup", request_id=key)
        with jobs.transaction() as db:
            jobs.set_mode(db, "ask")
            self.assertEqual(jobs.files.permission_items(db), [])
        self.assertEqual(jobs.dispatch("files", operation="status", request_id=key)["state"], "completed")


if __name__ == "__main__":
    unittest.main()
