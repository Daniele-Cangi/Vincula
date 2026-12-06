# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import windows_worker_install as installer


class WindowsReceiverProvisionTests(unittest.TestCase):
    def setUp(self):
        patches = ExitStack()
        self.addCleanup(patches.close)
        patch_ = patches.enter_context
        self.source = Path("/release").absolute()
        self.catalog = self.source.parent / "config" / "nodes.json"
        self.root = PureWindowsPath("C:/Users/Receiver/AppData/Local/Vincula-Jobs")
        raw = b'{"files":{"agent/jobs.py":{"sha256":"fixture"}}}'
        self.pin = sha256(raw).hexdigest()
        self.steps = Mock()
        self.steps.preflight.return_value = {"change_required": True, "reload_performed": False}
        self.steps.link.return_value = {"configured": True, "changed": True, "reload_performed": False}
        self.steps.prepare.return_value = {"state_id": "original-state"}
        self.steps.worker.return_value = {"state_id": "original-state", "worker_ready": True}
        self.observed = {"state_id": "original-state", "mode": "full", "native_execution_enabled": True}
        self.ssh = SimpleNamespace(key_file=(self.root / "core-authorized-keys").as_posix(),
                                   plan=self.steps.preflight, install=self.steps.link)
        patch_(patch.object(installer, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=1, dont_write_bytecode=True))))
        patch_(patch.object(installer.receiver_bootstrap, "owner_only"))
        patch_(patch.object(installer.windows_receiver, "account_name", return_value="Receiver"))
        patch_(patch.object(installer.jobs, "ROOT", self.root))
        patch_(patch.object(installer.jobs, "_core_node_info", return_value=self.observed))
        patch_(patch.object(installer.professional, "_manifest_bytes", return_value=raw))
        self.verify = patch_(patch.object(installer.professional, "verify_runtime_artifact"))
        self.admin = patch_(patch.object(installer.windows_openssh_install, "_admin_paths", return_value=self.ssh))
        patch_(patch.object(installer.local_setup, "setup", self.steps.prepare))
        patch_(patch.object(installer, "configure", self.steps.worker))

    def provision(self, *, apply=True, profile="full"):
        return installer.provision(self.source, self.pin, self.catalog, profile,
                                   installer.scheduler.S4U_LOGON, apply=apply)

    def test_preflight_has_no_setup_effects_and_apply_keeps_the_requested_profile(self):
        preview = self.provision(apply=False)
        self.assertFalse(preview["worker_ready"])
        self.assertEqual(preview["ssh_configuration"], self.steps.preflight.return_value)
        self.assertEqual([call[0] for call in self.steps.mock_calls], ["preflight"])
        self.verify.assert_called_once_with(self.source, self.pin)
        self.admin.assert_called_once_with("receiver", release_files=(self.source / "_release-manifest.json",
                                                                     self.source / "agent/jobs.py"))
        self.steps.reset_mock()
        for profile in ("full", "ask"):
            with self.subTest(profile=profile):
                self.observed["mode"] = profile
                result = self.provision(profile=profile)
                self.assertTrue(result["ok"])
                self.assertTrue(result["worker_ready"])
                self.assertFalse(result["ssh_ready"])
                self.assertEqual(result["profile"], profile)
                self.assertEqual([call[0] for call in self.steps.mock_calls],
                                 ["preflight", "prepare", "worker", "link"])
                self.steps.prepare.assert_called_once_with(profile, catalog=self.catalog)
                self.steps.worker.assert_called_once_with(self.source, self.pin, self.catalog,
                                                            installer.scheduler.S4U_LOGON, apply=True)
                self.steps.reset_mock()

    def test_different_profile_paths_are_refused_before_any_changes(self):
        self.ssh.key_file = "C:/Users/Other/AppData/Local/Vincula-Jobs/core-authorized-keys"
        with self.assertRaisesRegex(ValueError, "same local Windows profile"):
            self.provision()
        self.assertEqual(self.steps.mock_calls, [])

    def test_ssh_is_linked_only_after_original_worker_state_is_confirmed(self):
        self.steps.worker.return_value["state_id"] = "different-state"
        with self.assertRaisesRegex(ValueError, "original prepared state"):
            self.provision()
        self.steps.link.assert_not_called()
        self.steps.worker.return_value["state_id"] = "original-state"
        self.observed["mode"] = "ask"
        with self.assertRaisesRegex(ValueError, "original prepared state"):
            self.provision()
        self.steps.link.assert_not_called()
        self.observed["mode"] = "full"
        self.steps.link.side_effect = OSError("Temporary OpenSSH lock")
        result = self.provision()
        self.assertFalse(result["ok"])
        self.assertTrue(result["worker_ready"])
        self.assertFalse(result["ssh_configuration"]["configured"])
