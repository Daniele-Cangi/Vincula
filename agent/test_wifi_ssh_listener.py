# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import unittest

if not sys.platform.startswith("linux"):
    raise unittest.SkipTest("The NetworkManager listener runs on Linux.")

from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import wifi_ssh_listener as listener


SCOPE = {"interface": "wlan0", "bind": "192.0.2.4", "network": "192.0.2.0/24", "profile": "approved"}
PEER = "02:11:22:33:44:55"
SOURCE = b'from="192.0.2.3",restrict ssh-ed25519 YWJj owner\n'
CONFIG = b"""Port 2222
ListenAddress 192.0.2.10
AllowUsers owner@192.0.2.20
AuthorizedKeysFile /tmp/paired-old
PasswordAuthentication no
"""


class WiFiListenerTests(unittest.TestCase):
    def test_expired_neighbor_falls_back_to_the_approved_link_scan(self):
        cached = '[{"dst":"192.0.2.3","lladdr":"02:11:22:33:44:55","state":["STALE"]}]'
        discovered = {"status": "complete", "devices": [{"address": "192.0.2.9", "mac": PEER}]}
        with patch.object(listener, "command", return_value=cached), \
                patch.object(listener, "verify_neighbor", return_value=False) as confirm, \
                patch.object(listener, "active_arp", return_value=discovered) as scan:
            self.assertEqual(listener.address_for(SCOPE, [PEER]), IPv4Address("192.0.2.9"))
        confirm.assert_called_once_with(SCOPE, IPv4Address("192.0.2.3"), [PEER])
        self.assertEqual(scan.call_args.args[0], SCOPE)
        self.assertFalse(scan.call_args.kwargs["resolve_names"])

    def test_unapproved_or_ambiguous_network_disables_the_listener(self):
        with patch.object(listener, "arp_links", return_value=[SCOPE]):
            self.assertIsNone(listener.select_scope(["other-profile"]))
        with patch.object(listener, "arp_links", return_value=[SCOPE, {**SCOPE, "interface": "wlan1"}]):
            self.assertIsNone(listener.select_scope(["approved"]))
        with patch.object(listener, "active_arp") as scan:
            self.assertIsNone(listener.address_for(None, [PEER]))
            scan.assert_not_called()
        self.assertEqual(listener.render_keys(SOURCE, None), b"")
        config = listener.render_config(CONFIG, listener.LOOPBACK, None, Path("/tmp/denied"), "owner")
        self.assertIn(b"listenaddress 127.0.0.1\n", config)
        self.assertIn(b"allowusers owner@127.0.0.1\n", config)
        self.assertIn(b"PasswordAuthentication no\n", config)

    def test_existing_source_is_a_verified_hint_when_cache_is_empty(self):
        hint = IPv4Address("192.0.2.3")
        with patch.object(listener, "command", return_value="[]"), \
                patch.object(listener, "verify_neighbor", return_value=True) as confirm, \
                patch.object(listener, "active_arp") as scan:
            peer = listener.address_for(SCOPE, [PEER], [IPv4Address("192.0.3.8"), hint])
        self.assertEqual(peer, hint)
        confirm.assert_called_once_with(SCOPE, hint, [PEER])
        scan.assert_not_called()

    def test_only_the_key_source_is_replaced(self):
        actual = listener.render_keys(SOURCE, IPv4Address("192.0.2.12"))
        self.assertEqual(actual, SOURCE.replace(b"192.0.2.3", b"192.0.2.12"))
        with self.assertRaises(ValueError):
            listener.render_keys(SOURCE.replace(b",restrict", b',from="192.0.2.8"'), None)
        with self.assertRaises(ValueError):
            listener.render_config(CONFIG + b"ListenAddress 0.0.0.0\n", listener.LOOPBACK, None, Path("/tmp/denied"), "owner")

    def test_sshd_validation_matches_directive_names_without_changing_values(self):
        config = Path("/tmp/sshd_config")
        key_file = Path("/tmp/VinculaKeys")
        policy = {"sshd": Path("/usr/sbin/sshd")}
        effective = """port 2222
ListenAddress 192.0.2.4:2222
AllowUsers Owner@192.0.2.3
AuthorizedKeysFile /tmp/VinculaKeys
authenticationmethods publickey
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
permitrootlogin no
hostbasedauthentication no
trustedusercakeys none
authorizedkeyscommand none
allowtcpforwarding no
allowstreamlocalforwarding no
allowagentforwarding no
"""
        args = (policy, config, key_file, IPv4Address(SCOPE["bind"]), IPv4Address("192.0.2.3"), "Owner")
        with patch.object(listener, "command", side_effect=[effective, ""]) as command:
            self.assertEqual(listener.validate_sshd(*args), 2222)
            self.assertEqual(command.call_args.args, ("/usr/sbin/sshd", "-t", "-f", str(config)))
        with patch.object(listener, "command", return_value=effective.replace("/tmp/VinculaKeys", "/tmp/vinculakeys")):
            with self.assertRaisesRegex(ValueError, "effective OpenSSH listener"):
                listener.validate_sshd(*args)

    def test_failed_reload_does_not_record_the_generation_as_applied(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            config = root / "sshd_config"
            keys = root / "source.keys"
            listener.staged_file(root, CONFIG).replace(config)
            listener.staged_file(root, SOURCE).replace(keys)
            policy = {"config": config, "keys": keys, "profiles": ["approved"], "peer_macs": [PEER],
                      "service": "test-sshd.service"}
            with patch.object(listener, "verify_service"), patch.object(listener, "select_scope", return_value=SCOPE), \
                    patch.object(listener, "address_for", return_value=IPv4Address("192.0.2.9")), \
                    patch.object(listener, "socket_inode", return_value="old"), \
                    patch.object(listener, "validate_sshd", return_value=2222), \
                    patch.object(listener, "reload_listener", side_effect=[RuntimeError(), None]) as reloader:
                with self.assertRaises(RuntimeError):
                    listener.reconcile(policy, True)
                self.assertFalse((root / "sshd_config.applied").exists())
                self.assertFalse(listener.reconcile(policy, True)["changed"])
                self.assertFalse(listener.reconcile(policy, True)["changed"])
                self.assertEqual(reloader.call_count, 2)


if __name__ == "__main__":
    unittest.main()
