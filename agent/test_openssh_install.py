# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import openssh_install


class KeyPathTests(unittest.TestCase):
    def test_exact_arguments_or_reject_ambiguous_parser_output(self):
        lines = ["authorizedkeysfile .ssh/keys with space"]
        first = 'debug3: /etc/ssh/sshd_config:3 setting AuthorizedKeysFile ".ssh/keys with space"'
        other = "debug3: /etc/ssh/sshd_config:13 setting AuthorizedKeysFile .ssh/keys with space"
        self.assertEqual(openssh_install._key_paths(lines, first), (".ssh/keys with space",))
        with self.assertRaisesRegex(ValueError, "preserved exactly"):
            openssh_install._key_paths(lines, first + "\n" + other)
        self.assertEqual(openssh_install._key_paths(["authorizedkeysfile none"], ""), ())

    def test_parser_keeps_a_quoted_path_containing_trace_keywords(self):
        path = ".ssh/archive:12 setting AuthorizedKeysFile backup"
        trace = f'debug3: /etc/ssh/sshd_config.d/file with spaces.conf:9 setting AuthorizedKeysFile "{path}"'
        self.assertEqual(openssh_install._key_paths(["authorizedkeysfile " + path], trace), (path,))

    def test_title_case_dump_preserves_existing_key_path_case(self):
        path = ".ssh/Existing Keys"
        line = "AuthorizedKeysFile " + path
        trace = f'debug3: /etc/ssh/sshd_config:3 setting AuthorizedKeysFile "{path}"'
        installer = openssh_install.Installer("account", Path("/home/account/keys"))
        with patch.object(installer, "_invoke", return_value=(["PasswordAuthentication no", line], trace)):
            self.assertEqual(installer._effective(Path("sshd_config")), ((path,), ["PasswordAuthentication no"]))

    @unittest.skipUnless(sys.platform == "linux", "Linux OpenSSH systemd actions")
    def test_reload_is_limited_to_the_standard_listener_and_never_uses_restart(self):
        state = """Id=ssh.service
LoadState=loaded
ActiveState=active
CanReload=yes
NeedDaemonReload=no
FragmentPath=/usr/lib/systemd/system/ssh.service
DropInPaths=
Environment=
PassEnvironment=
EnvironmentFiles=/etc/default/ssh (ignore_errors=yes)
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; status=0/0 }
ExecReload={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t ; ignore_errors=no ; status=0/0 }
ExecReload={ path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ; ignore_errors=no ; status=0/0 }
"""
        target = Path("/home/account/.local/share/vincula-jobs/core-authorized-keys")
        for expected, service in (
                ("reloaded", state),
                ("inactive", state.replace("ActiveState=active", "ActiveState=inactive")),
                ("manual", state.replace("NeedDaemonReload=no", "NeedDaemonReload=yes")),
                ("manual", state.replace("-HUP $MAINPID", "-TERM $MAINPID")),
                ("manual", state.replace("DropInPaths=", "DropInPaths=/etc/systemd/system/ssh.service.d/site.conf"))):
            with self.subTest(expected=expected, service=service):
                installer = openssh_install.Installer("account", target, _trust=lambda _path: None)
                with patch.object(installer, "_systemctl", return_value=service) as ctl, \
                        patch.object(installer, "_read", return_value=(None, None, ([str(target)], []))), \
                        patch.object(openssh_install.os.path, "lexists", return_value=False), \
                        patch.object(Path, "resolve", autospec=True, side_effect=lambda path, **_kwargs: path):
                    self.assertEqual(installer._reload_listener(), expected)
                self.assertEqual([call.args[0] for call in ctl.call_args_list],
                                 ["show", "reload"] if expected == "reloaded" else ["show"])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux OpenSSH configuration")
class OpenSSHInstallTests(unittest.TestCase):
    def setUp(self):
        import pwd

        executable = os.environ.get("VINCULA_TEST_SSHD") or shutil.which("sshd")
        if not executable or not shutil.which("ssh-keygen") or not Path("/run/sshd").is_dir():
            self.skipTest("An OpenSSH parser and its runtime directory are required.")
        binary = Path(executable).resolve()
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        key = self.root / "host-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=10)
        self.config = self.root / "sshd_config"
        self.owner = pwd.getpwuid(os.getuid()).pw_name
        self.auth = self.root / "owner home 100%" / "core-authorized-keys"
        self.base = f"HostKey {key}\nPasswordAuthentication no\n"
        extracted = binary.parent.parent / "lib/openssh"
        if binary != Path("/usr/sbin/sshd") and (extracted / "sshd-session").exists():
            self.base += (f"SshdSessionPath {extracted / 'sshd-session'}\n"
                          f"SshdAuthPath {extracted / 'sshd-auth'}\n")
        self.installer = openssh_install.Installer(self.owner, self.auth, _config=self.config, _sshd=binary,
                                                   _uid=os.getuid(), _trust=lambda _: None)

    def test_installs_exact_key_extension_and_keeps_earlier_address_match(self):
        include = self.root / "keys.conf"
        include.write_text('AuthorizedKeysFile ".ssh/personal with spaces" .ssh/backup\n')
        original = (self.base + f"Include {include}\nMatch Address 192.0.2.0/24\n"
                    "    AuthorizedKeysFile .ssh/isolated\n").encode()
        self.config.write_bytes(original)
        self.config.chmod(0o640)
        os.setxattr(self.config, "user.vincula_fixture", b"original")
        remote = f"user={self.owner},host=peer,addr=192.0.2.8,laddr=192.0.2.9,lport=22"
        previous_remote, _ = self.installer._invoke(self.config, "-T", "-C", remote)
        self.installer.plan()
        self.assertEqual(self.config.read_bytes(), original)
        outcome = self.installer.install()
        self.assertTrue(outcome["changed"])
        self.assertFalse(outcome["reload_performed"])
        self.assertEqual(Path(outcome["backup"]).read_bytes(), original)
        self.assertTrue(self.config.read_bytes().startswith(original))
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.assertEqual(os.getxattr(self.config, "user.vincula_fixture"), b"original")
        current_remote, _ = self.installer._invoke(self.config, "-T", "-C", remote)
        self.assertEqual(previous_remote, current_remote)
        current, _ = self.installer._effective(self.config, owner=True)
        self.assertEqual(current, (".ssh/personal with spaces", ".ssh/backup", str(self.auth).replace("%", "%%")))
        inode = self.config.stat().st_ino
        self.assertFalse(self.installer.install()["changed"])
        self.assertEqual(self.config.stat().st_ino, inode)

    def test_explicit_earlier_owner_rule_stays_in_place(self):
        original = (self.base + f"Match User {self.owner}\n    AuthorizedKeysFile none\n").encode()
        self.config.write_bytes(original)
        self.config.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "existing OpenSSH Match"):
            self.installer.install()
        self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse(list(self.root.glob(".vincula-openssh-before-*")))

    def test_rollback_restores_an_edit_to_the_displaced_file(self):
        original = self.base.encode()
        revised = original + b"# simulated administrator edit on original inode\n"
        self.config.write_bytes(original)
        self.config.chmod(0o600)
        swap = openssh_install._swap
        observations = []

        def inject(first, second):
            swap(first, second)
            observations.append(True)
            if len(observations) == 1:
                first.write_bytes(revised)

        with patch.object(openssh_install, "_swap", side_effect=inject):
            with self.assertRaisesRegex(ValueError, "edit raced"):
                self.installer.install()
        self.assertEqual(len(observations), 2)
        self.assertEqual(self.config.read_bytes(), revised)
        self.assertFalse(list(self.root.glob(".vincula-openssh-before-*")))
