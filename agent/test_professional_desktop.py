# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock
from uuid import uuid4

import node_enrollment
import professional_desktop as desktop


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
