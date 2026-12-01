import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from professional_mobile import exclusive_session, paths, select_interface


class MobilePackageProfileTests(unittest.TestCase):
    def test_create_dedicated_profile_and_reject_existing_nonempty_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "existing").touch()
            with self.assertRaisesRegex(ValueError, "empty"):
                paths(root, create=True)
            profile = root / "package"
            discovery, mobile = paths(profile, create=True)
            self.assertEqual((discovery.name, mobile.name), ("discovery", "mobile"))
            self.assertEqual(paths(profile, create=True), (discovery, mobile))

    def test_second_session_cannot_open_same_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with exclusive_session(root):
                with self.assertRaisesRegex(ValueError, "already running"):
                    with exclusive_session(root):
                        self.fail("Duplicate session opened")
            with exclusive_session(root):
                pass

    def test_interface_selection_rejects_ambiguous_network(self):
        client = SimpleNamespace(call=lambda _: {"interfaces": [
            {"name": "loopback", "address": "127.0.0.1"},
            {"name": "virtual", "address": "169.254.1.1"},
            {"name": "wifi", "address": "192.168.10.1"},
            {"name": "ethernet", "address": "192.168.20.1"},
        ]})
        self.assertEqual(select_interface(client, "wifi")[0], "wifi")
        for choice in (None, "virtual"):
            with self.assertRaisesRegex(ValueError, "authorized interface"):
                select_interface(client, choice)
