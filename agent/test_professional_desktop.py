# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import jobs
import node_enrollment
import professional_desktop as desktop
import professional_group


class ProfessionalDesktopTests(unittest.TestCase):
    def test_controller_reuses_one_private_identity_and_refuses_a_mismatched_public_key(self):
        with TemporaryDirectory() as temp:
            parent = Path(temp).resolve() / "professional-identity"
            origin = str(uuid4())
            private, public = desktop.controller_identity(parent, origin)
            first = (private.stat().st_ino, public.read_bytes())
            self.assertEqual(node_enrollment.ed25519_public_key(first[1].decode().strip())["type"], "ssh-ed25519")
            self.assertEqual(desktop.controller_identity(parent, origin), (private, public))
            self.assertEqual((private.stat().st_ino, public.read_bytes()), first)
            other, other_public = desktop.controller_identity(parent, str(uuid4()))
            self.assertNotEqual(other_public.read_bytes(), first[1])
            self.assertNotEqual(other, private)
            public.write_bytes(other_public.read_bytes())
            with self.assertRaisesRegex(ValueError, "cambiata"):
                desktop.controller_identity(parent, origin)
            self.assertEqual(public.read_bytes(), other_public.read_bytes())
            self.assertEqual(private.stat().st_ino, first[0])

    def test_network_choices_use_local_provider_addresses_and_remove_duplicates(self):
        discovery = Mock()
        discovery.call.return_value = {"interfaces": [
            {"name": "loopback", "address": "127.0.0.1"},
            {"name": "Ethernet", "address": "192.0.2.3"},
            {"name": "Alias", "address": "192.0.2.3"},
            {"name": "Wi-Fi", "address": "192.0.2.7"}]}
        self.assertEqual(desktop.selectable_networks(discovery), [
            {"name": "Ethernet", "address": "192.0.2.3"},
            {"name": "Wi-Fi", "address": "192.0.2.7"}])
        discovery.call.assert_called_once_with("interfaces")

    def test_group_choices_use_configured_core_routes_and_current_delegates(self):
        local, peer, legacy = (str(uuid4()) for _ in range(3))
        with TemporaryDirectory() as temp:
            root = jobs.transfer_storage._directory(Path(temp).resolve() / "jobs", create=True, private=True)
            catalog, release = root / "nodes.json", root / "release"
            pin = "f" * 64
            registered = SimpleNamespace(local_id=local, nodes=[
                SimpleNamespace(node_id=local, label="Questo PC", route=None),
                SimpleNamespace(node_id=peer, label="Peer", route=jobs.node_registry.Route(
                    "peer", (), core_state_id=str(uuid4()))),
                SimpleNamespace(node_id=legacy, label="Legacy", route=jobs.node_registry.Route("legacy", ())),
            ])
            approved = {peer: SimpleNamespace(binding=str(uuid4())), legacy: SimpleNamespace(binding=None)}
            with patch.object(jobs, "ROOT", root), patch.object(desktop.nodes, "validate", return_value=registered), \
                    patch.object(jobs.node_ssh, "read_managed_keys", return_value=(None, approved)):
                self.assertEqual(desktop.ticket_options(catalog, {}, release, pin, [])["controllers"],
                                 [{"id": peer, "label": "Peer"}])
                desktop.configure_ticket_provider(
                    {"catalog": str(catalog), "release": str(release), "pin": pin, "bind": "192.0.2.7"}, [peer])
                options = desktop.ticket_options(catalog, {}, release, pin, [])
                self.assertEqual([row["id"] for row in options["controllers"]], [local, peer])
                self.assertEqual(options["initiators"], [{"id": peer, "label": "Peer"}])
                self.assertEqual(options["delegation"], {"initiators": [peer], "bind": "192.0.2.7"})


class GroupCancellationTests(unittest.IsolatedAsyncioTestCase):
    async def test_desktop_close_waits_for_group_cleanup_before_reporting_cancelled(self):
        requested = Event()
        cleaned = []

        async def hold(*_arguments):
            requested.set()
            try:
                await asyncio.Future()
            finally:
                cleaned.append(True)

        def notified(state):
            self.assertEqual(state, "cancelled")
            self.assertEqual(cleaned, [True])

        with patch.object(professional_group, "_collect_group", side_effect=hold):
            self.assertTrue(await professional_group.collect_group(None, [], None, notified, cancelled=requested))
