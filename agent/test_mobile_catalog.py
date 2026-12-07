# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

import jobs
import server
import vincula_capabilities as caps
from transfer_storage import _open


class MobileGatewayTests(unittest.TestCase):
    def test_owner_catalog_accepts_multiple_android_identities_and_ignores_revoked(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            entries = [{"node_id": str(uuid4()), "label": label,
                        "python": str(root / "python"), "profile": str(root / "discovery"),
                        "state": str(root / label)} for label in ("One", "Two")]
            config = root / caps.MOBILE_CONTROLLERS
            with _open(config, private=True, create=True, write=True) as stream:
                stream.write(json.dumps({"version": 1, "controllers": entries}).encode())
            with patch.object(caps, "_mobile_operation", side_effect=[{"node_id": entries[0]["node_id"]}, None]):
                self.assertEqual(len(caps.mobile_dispatch(root, "catalog")), 1)
            with patch.object(caps, "_mobile_operation") as run:
                with self.assertRaises(ValueError):
                    caps.mobile_dispatch(root, "submit", entries[0]["node_id"], job_id=str(uuid4()),
                                         capability="sensor.camera.photo", expires_at=1, python="/foreign")
                run.assert_not_called()


    def test_invalid_adapter_envelope_leaves_other_mobile_nodes_available(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "mobile-jobs.sqlite3").touch()
            entries = [{"node_id": str(uuid4()), "label": label,
                        "python": str(root / "python"), "profile": str(root / "discovery"),
                        "state": str(root)} for label in ("One", "Two")]

            def adapter(argv, *, input, **options):
                entry = json.loads(input)["entry"]
                reply = None if entry["label"] == "One" else {"associated": True, "value": {"label": "Two"}}
                return SimpleNamespace(returncode=0, stdout=json.dumps(reply).encode())

            with patch.object(caps.subprocess, "run", side_effect=adapter):
                one, two = caps._mobile_catalog({entry["node_id"]: entry for entry in entries})
            self.assertEqual(one["availability"], "unavailable")
            self.assertEqual(two, {"label": "Two"})

    def test_mobile_rpc_rejects_replaced_core_database_before_opening_provider(self):
        with TemporaryDirectory() as directory:
            database = Path(directory) / "jobs.sqlite3"
            jobs.initialize_schema(database)
            expected = jobs._EXPECTED_CORE_STATE.set(str(uuid4()))
            try:
                with patch.object(jobs, "DATABASE", database), patch.object(jobs.capabilities, "mobile_dispatch") as call:
                    with self.assertRaisesRegex(ValueError, "destination Core state changed"):
                        jobs.dispatch("mobile", operation="catalog")
                    call.assert_not_called()
            finally:
                jobs._EXPECTED_CORE_STATE.reset(expected)


    def test_mobile_bridge_releases_core_read_before_opening_provider(self):
        with TemporaryDirectory() as directory:
            database = Path(directory) / "jobs.sqlite3"
            state_id = str(uuid4())
            jobs.initialize_schema(database, state_id=state_id)

            def provider(*args, **kwargs):
                with jobs.transaction() as db:
                    jobs.set_mode(db, "full")
                return []

            expected = jobs._EXPECTED_CORE_STATE.set(state_id)
            try:
                with patch.object(jobs, "DATABASE", database), patch.object(jobs.capabilities, "mobile_dispatch",
                                                                           side_effect=provider):
                    self.assertEqual(jobs.dispatch("mobile", operation="catalog"), [])
                    with jobs.transaction(read_only=True) as db:
                        self.assertEqual(jobs.mode(db), "full")
            finally:
                jobs._EXPECTED_CORE_STATE.reset(expected)

class MobileCatalogTests(unittest.IsolatedAsyncioTestCase):
    async def test_declared_phone_is_routed_to_unique_registered_host(self):
        first, second, phone = (str(uuid4()) for _ in range(3))
        hosts = [SimpleNamespace(node_id=node, route=None) for node in (first, second)]
        received = []
        def request(node, fields):
            if fields["operation"] == "catalog":
                if node == second:
                    return []
                return [{"schema_version": 1, "platform": "android", "label": "Phone",
                         "node_id": phone, "availability": "available", "capabilities": [
                             {"capability_id": "sensor.camera.photo", "version": 1,
                              "consent": "standing", "result": "photo"}]}]
            received.append((node, fields))
            return {"state": "queued"}
        with patch.object(server, "registry", return_value=SimpleNamespace(nodes=hosts)), \
                patch.object(server, "destination_request", side_effect=request):
            gateway, descriptor = await server.mobile_destination(UUID(phone))
            self.assertEqual((gateway.node_id, descriptor.platform), (first, "android"))
            self.assertEqual(descriptor.capabilities[0].consent, "standing")
            job = str(uuid4())
            self.assertEqual(await server.mobile_call(UUID(phone), "read", job_id=job), {"state": "queued"})
            self.assertEqual(received, [(first, {"action": "mobile", "operation": "read",
                                                "node_id": phone, "job_id": job})])

    async def test_photo_is_returned_as_mcp_image_with_separate_metadata(self):
        bits = base64.b64encode(b"\xff\xd8image\xff\xd9").decode()
        with patch.object(server, "mobile_call", return_value={"state": "completed",
                          "photo": {"jpeg_base64": bits, "width": 3, "height": 2}}):
            reply = await server.read_mobile_job(uuid4(), uuid4())
        self.assertEqual(reply.structured_content["photo"], {"width": 3, "height": 2, "mime_type": "image/jpeg"})
        self.assertEqual(reply.content[-1].data, bits)
