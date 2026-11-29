# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native owner-TEMP endpoint locks; no DB, worker, SSH or existing ACL repair."""
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from uuid import uuid4

import jobs


class LargeFileLockSecurityTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-endpoint-lock-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "root"
        self.root.mkdir()
        self.runtime = SimpleNamespace(ROOT=self.root, process_lock=jobs.process_lock, files=jobs.files)
        self.key = str(uuid4())
        self.directory = self.root / "large-file-locks"
        self.lock = self.directory / (self.key + ".lock")

    def test_original_lock_inode_and_contents_survive_repeated_ownership(self):
        with jobs.large_files._owned(self.runtime, self.key):
            info = self.lock.lstat()
            expected_identity = (info.st_dev, info.st_ino)
        # Read/write outside the native lock: Windows byte-range locks prohibit
        # unrelated reads while held. The original sentinel must never truncate.
        self.lock.write_bytes(b"original endpoint lock")
        with jobs.large_files._owned(self.runtime, self.key):
            current = self.lock.lstat()
            actual_identity = (current.st_dev, current.st_ino)
            self.assertEqual(actual_identity, expected_identity)
            self.assertEqual(current.st_size, len(b"original endpoint lock"))
        self.assertEqual(self.lock.read_bytes(), b"original endpoint lock")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)

    @unittest.skipUnless(sys.platform == "win32", "Native Windows SID/DACL qualification")
    def test_new_directory_and_inherited_lock_grant_explicit_current_account(self):
        import win32security as security
        _, account = jobs.transfer_storage._windows_account()
        trusted = {account, "S-1-5-18", "S-1-5-32-544"}
        with jobs.large_files._owned(self.runtime, self.key):
            expected_identity = (self.lock.stat().st_dev, self.lock.stat().st_ino)
            for path in (self.directory, self.lock):
                jobs.transfer_storage._windows_security(path)
                descriptor = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT,
                    security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION)
                acl = descriptor.GetSecurityDescriptorDacl()
                allows = {security.ConvertSidToStringSid(acl.GetAce(i)[2]): acl.GetAce(i)[1]
                          for i in range(acl.GetAceCount())
                          if acl.GetAce(i)[0][0] == security.ACCESS_ALLOWED_ACE_TYPE}
                self.assertEqual(set(allows), trusted)
                self.assertTrue(all(mask & 0x1f01ff == 0x1f01ff for mask in allows.values()))
                self.assertNotIn("S-1-3-4", allows)
        actual_identity = (self.lock.stat().st_dev, self.lock.stat().st_ino)
        self.assertEqual(actual_identity, expected_identity)

    @unittest.skipUnless(sys.platform == "win32", "Native preexisting OWNER_RIGHTS refusal")
    def test_existing_owner_rights_directory_is_refused_without_repair_or_lock_creation(self):
        import win32file
        import win32security as security
        import pywintypes
        # Reproduce the observed mkdir(0700) DACL independently of the Python
        # version running CI. This fixture owns an empty directory only.
        descriptor = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)", 1)
        attributes = pywintypes.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        win32file.CreateDirectory(str(self.directory), attributes)
        def before():
            info = self.directory.lstat()
            sd = security.GetNamedSecurityInfo(str(self.directory), security.SE_FILE_OBJECT, 0x7)
            return ((info.st_dev, info.st_ino),
                    security.ConvertSecurityDescriptorToStringSecurityDescriptor(sd, 1, 0x7))
        original = before()
        ownership = jobs.large_files._owned(self.runtime, self.key)
        with self.assertRaisesRegex(ValueError, "another Windows principal"):
            with ownership:
                pass
        self.assertEqual(before(), original)
        self.assertFalse(self.lock.exists())

    @unittest.skipUnless(sys.platform == "win32", "Native existing OWNER_RIGHTS lock refusal")
    def test_existing_owner_rights_lock_is_refused_without_inode_or_acl_repair(self):
        import win32con
        import win32file
        import win32security as security
        import pywintypes
        jobs.transfer_storage._directory(self.directory, private=True, create=True)
        attributes = pywintypes.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)", 1)
        handle = win32file.CreateFile(str(self.lock), win32con.GENERIC_WRITE,
                                     win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
                                     attributes, win32con.CREATE_NEW, 0, None)
        handle.Close()
        def before():
            info = self.lock.lstat()
            sd = security.GetNamedSecurityInfo(str(self.lock), security.SE_FILE_OBJECT, 0x7)
            return ((info.st_dev, info.st_ino), info.st_size,
                    security.ConvertSecurityDescriptorToStringSecurityDescriptor(sd, 1, 0x7))
        original = before()
        # A Limited token can fail the open first; an elevated owner can open
        # but must still reject OW. Neither outcome may rewrite the existing ACL.
        ownership = jobs.large_files._owned(self.runtime, self.key)
        with self.assertRaises((ValueError, PermissionError)):
            with ownership:
                pass
        self.assertEqual(before(), original)


if __name__ == "__main__":
    unittest.main()
