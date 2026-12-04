# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import transfer_storage
import windows_openssh_install as setup


class WindowsConfigurationTests(unittest.TestCase):
    def test_scoped_key_rules_allow_an_earlier_exact_user_match(self):
        source = b"HostKey host\r\nMatch Group administrators\r\n AuthorizedKeysFile admin-keys\r\n"
        self.assertEqual(setup._account_scoped(source.splitlines(keepends=True)), 1)
        installer = setup.Installer("receiver", r"C:\Users\Core User\core-authorized-keys",
                                    config="sshd_config", sshd="sshd.exe", program_data="ProgramData")
        generated = installer.candidate_bytes(source, ("admin-keys",), 1)
        self.assertIn(b'AuthorizedKeysFile "admin-keys" "C:/Users/Core User/core-authorized-keys"\r\n', generated)
        self.assertTrue(generated.endswith(b"Match Group administrators\r\n AuthorizedKeysFile admin-keys\r\n"))

    def test_network_key_rules_and_includes_block_inserting_a_new_earliest_match(self):
        for source in (b"Include sshd_config.d/*\n", b"Match Address 192.0.2.0/24\n AuthorizedKeysFile restricted\n",
                       b"Match=User receiver LocalPort 2222\n AuthorizedKeysFile restricted\n"):
            self.assertIsNone(setup._account_scoped(source.splitlines(keepends=True)))
        self.assertEqual(setup._account_scoped([b"Match Address 192.0.2.0/24\n", b"    PasswordAuthentication no\n"]), 0)

    def test_only_dacl_inheritance_bookkeeping_is_ignored(self):
        self.assertTrue(setup._same_protection("O:BAD:P(A;;FA;;;SY)", "O:BAD:PAI(A;;FA;;;SY)"))
        self.assertFalse(setup._same_protection("O:BAD:P(A;;FA;;;SY)", "O:BAD:AI(A;;FA;;;SY)"))
        self.assertFalse(setup._same_protection("O:BAD:P(A;;FA;;;SY)", "O:BAD:PAI(A;;FA;;;WD)"))


@unittest.skipUnless(sys.platform == "win32", "Native Windows OpenSSH parser and file replacement")
class WindowsOpenSSHInstallTests(unittest.TestCase):
    def setUp(self):
        import win32api

        executable = Path(os.environ.get("VINCULA_TEST_WINDOWS_SSHD") or
                          Path(win32api.GetSystemDirectory()) / "OpenSSH/sshd.exe")
        generator = executable.with_name("ssh-keygen.exe")
        if not executable.is_file() or not generator.is_file():
            self.skipTest("Win32 OpenSSH server and key generator are required.")
        directory = TemporaryDirectory(prefix="Vincula OpenSSH ")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        host_key = root / "host"
        subprocess.run([str(generator), "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)],
                       capture_output=True, check=True, timeout=15)
        owner = win32api.GetUserName().lower()
        self.config = root / "sshd_config"
        original = (f'HostKey "{host_key.as_posix()}"\r\nPasswordAuthentication no\r\n'
                    'AuthorizedKeysFile ".ssh/personal with spaces"\r\n'
                    f'Match User {owner}\r\n    AuthorizedKeysFile ".ssh/existing key"\r\n').encode()
        with transfer_storage._open(self.config, private=True, create=True, write=True) as stream:
            stream.write(original)
        self.auth = root / "core-authorized-keys"
        self.installer = setup.Installer(owner, self.auth, config=self.config, sshd=executable, program_data=root)
        self.before = setup._snapshot(self.config)

    def test_earlier_user_link_keeps_existing_keys_and_preserves_backup_and_acl(self):
        self.assertTrue(self.installer.plan()["change_required"])
        self.assertEqual(setup._snapshot(self.config), self.before)
        applied = self.installer.install()
        self.assertTrue(applied["changed"])
        self.assertFalse(applied["reload_performed"])
        self.assertEqual(setup._snapshot(Path(applied["backup"])), self.before)
        self.assertTrue(setup._same_protection(setup._snapshot(self.config).acl, self.before.acl))
        self.assertEqual(self.installer.effective(self.config, self.installer.contexts[0])[0],
                         (".ssh/existing key", self.auth.as_posix()))
        self.assertFalse(self.installer.install()["changed"])

    def test_rollback_restores_an_edit_to_the_displaced_original(self):
        replace = setup._replace
        edited = self.before.raw + b"# concurrent administrator edit\r\n"
        calls = []

        def race(target, source, backup):
            replace(target, source, backup)
            calls.append(backup)
            if len(calls) == 1:
                backup.write_bytes(edited)

        with patch.object(setup, "_replace", side_effect=race), self.assertRaisesRegex(ValueError, "edit raced"):
            self.installer.install()
        self.assertEqual(len(calls), 2)
        restored = setup._snapshot(self.config)
        self.assertEqual(restored.raw, edited)
        self.assertEqual(restored.identity, self.before.identity)
        self.assertTrue(setup._same_protection(restored.acl, self.before.acl))
