# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Link the Core authorization file to the selected Windows OpenSSH account."""

import argparse
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shlex
import stat
import subprocess
import sys
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import openssh_install as parser
import transfer_storage as storage


SECURITY_INFORMATION = 0x17  # Owner, group, DACL and mandatory integrity label.
SYSTEM = "S-1-5-18"
ADMINISTRATORS = "S-1-5-32-544"
require = parser.require


def _directive(line):
    match = re.match(rb"^\s*([a-zA-Z]+)(?:\s*=?\s+|\s*=\s*|$)(.*)", line)
    return (match[1].lower(), match[2]) if match else (b"", b"")


def _account_scoped(lines):
    """A first user match is safe only when earlier key rules are network-independent."""
    first, uniform = len(lines), True
    for index, line in enumerate(lines):
        name, arguments = _directive(line)
        if name == b"include":
            return None
        if name == b"match":
            first = min(first, index)
            tokens = shlex.split(arguments.decode("utf-8").lower(), comments=True)
            uniform = tokens == ["all"] or (bool(tokens) and len(tokens) % 2 == 0
                                             and set(tokens[::2]) <= {"user", "group"})
        if name == b"authorizedkeysfile" and not uniform:
            return None
    return first


def _same_protection(left, right):
    # ReplaceFileW can record that it processed automatic inheritance. Preserve
    # the protected bit, owner, group, mandatory label and every actual ACE.
    flags = re.compile(r"(?<=D:)(?:P|AI|AR)+(?=\(|S:|$)")
    return flags.sub(lambda match: match[0].replace("AI", ""), left) == flags.sub(
        lambda match: match[0].replace("AI", ""), right)


@dataclass(frozen=True)
class Snapshot:
    raw: bytes
    identity: tuple
    acl: str


def _snapshot(path):
    import win32security as security

    with storage._open(path) as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(parser.MAX_CONFIG + 1)
        require(opened.st_nlink == 1 and len(raw) <= parser.MAX_CONFIG and b"\x00" not in raw,
                "The OpenSSH configuration must be a bounded, singly linked file.")
        descriptor = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, SECURITY_INFORMATION)
        acl = security.ConvertSecurityDescriptorToStringSecurityDescriptor(descriptor, 1, SECURITY_INFORMATION)
        after = os.fstat(stream.fileno())
        require(storage._identity(opened) == storage._identity(after) and os.path.samestat(after, path.lstat()),
                "The OpenSSH configuration changed during inspection.")
    return Snapshot(raw, (after.st_dev, after.st_ino), acl)


def _create(path, raw, acl):
    """Create the candidate with the existing security descriptor from the start."""
    import pywintypes
    import win32con
    import win32file
    import win32security

    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.bInheritHandle = False
    attributes.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(acl, 1)
    handle = win32file.CreateFile(str(path), win32con.GENERIC_WRITE, 0, attributes, win32con.CREATE_NEW, 0, None)
    try:
        result, size = win32file.WriteFile(handle, raw)
        require(result == 0 and size == len(raw), "The staged OpenSSH configuration is incomplete.")
        win32file.FlushFileBuffers(handle)
    except BaseException:
        try:
            original = path.lstat()
        finally:
            handle.Close()
        storage._unlink_owned(path, original)
        raise
    handle.Close()
    return path.lstat()


@contextmanager
def _lock(path):
    import win32con
    import win32file

    handle = win32file.CreateFile(str(path), win32con.GENERIC_READ | win32con.GENERIC_WRITE,
        0, storage._windows_attributes(), win32con.OPEN_ALWAYS, 0x00200000, None)
    try:
        info = path.lstat()
        require(stat.S_ISREG(storage._safe(info).st_mode) and info.st_nlink == 1, "Unsafe OpenSSH installer lock.")
        yield
    finally:
        handle.Close()


def _replace(target, replacement, backup):
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    function = kernel.ReplaceFileW
    function.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                         wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    function.restype = wintypes.BOOL
    if not function(str(target), str(replacement), str(backup), 0, None, None):
        raise ctypes.WinError(ctypes.get_last_error())


class Installer:
    def __init__(self, owner, authorization_file, *, config, sshd, program_data):
        require(isinstance(owner, str) and re.fullmatch(r"[a-z0-9_][a-z0-9_.-]{0,62}", owner),
                "Select a literal local Windows account in lowercase.")
        path = PureWindowsPath(authorization_file)
        require(path.is_absolute() and ".." not in path.parts and str(path).isprintable()
                and re.fullmatch(r"[a-zA-Z]:", path.drive)
                and path.name == "core-authorized-keys", "Select an absolute local Core authorization file.")
        self.owner = owner
        self.config = Path(config)
        self.sshd = Path(sshd)
        self.program_data = Path(program_data)
        self.key_file = path.as_posix().replace("%", "%%")
        self.marker = f"# Vincula Core OpenSSH account {owner}".encode("ascii")
        self.contexts = tuple(
            f"user={owner},host={host},addr={address},laddr={local},lport=22"
            for host, address, local in (("localhost", "127.0.0.1", "127.0.0.1"),
                                         ("peer.example", "192.0.2.25", "192.0.2.26")))

    def invoke(self, config, *arguments):
        env = os.environ | {"PROGRAMDATA": str(self.program_data), "LANG": "C"}
        result = subprocess.run([str(self.sshd), *arguments, "-f", str(config)], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15, env=env)
        require(result.returncode == 0, "Win32 OpenSSH rejected the selected configuration.")
        require(len(result.stdout) <= parser.MAX_CONFIG and len(result.stderr) <= 8 * parser.MAX_CONFIG,
                "OpenSSH diagnostics exceed their supported bound.")
        return result.stdout.decode("utf-8").splitlines(), result.stderr.decode("utf-8")

    def effective(self, config, context=None):
        arguments = ("-T", "-ddd") if context is None else ("-T", "-ddd", "-C", context)
        lines, trace = self.invoke(config, *arguments)
        return parser._key_paths(lines, trace), [line for line in lines if not line.startswith(parser.KEYS_PREFIX)]

    def candidate_bytes(self, original, keys, index):
        newline = b"\r\n" if b"\r\n" in original else b"\n"
        lines = original.splitlines(keepends=True)
        before, after = b"".join(lines[:index]), b"".join(lines[index:])
        if before and not before.endswith(b"\n"):
            before += newline
        rule = "    AuthorizedKeysFile " + " ".join(map(parser._quote, (*keys, self.key_file)))
        return before + newline.join((self.marker, f"Match User {self.owner}".encode("ascii"),
                                      rule.encode("utf-8"), b"")) + after

    def linked(self, keys):
        return any(PureWindowsPath(key) == PureWindowsPath(self.key_file) for key in keys)

    @contextmanager
    def stage(self, raw, acl):
        path = self.config.with_name(".vincula-openssh-" + uuid4().hex)
        original = _create(path, raw, acl)
        try:
            yield path
        finally:
            try:
                storage._unlink_owned(path, original)
            except FileNotFoundError:
                pass  # ReplaceFileW consumed the candidate.

    def verify(self, candidate, global_settings, owner_settings):
        self.invoke(candidate, "-t")
        if self.effective(candidate) != global_settings:
            return False
        return all(self.effective(candidate, context) == (keys if self.linked(keys) else (*keys, self.key_file), other)
                   for context, (keys, other) in zip(self.contexts, owner_settings, strict=True))

    def prepare(self):
        original = _snapshot(self.config)
        self.invoke(self.config, "-t")
        global_settings = self.effective(self.config)
        owner_settings = [self.effective(self.config, context) for context in self.contexts]
        require(_snapshot(self.config) == original, "The OpenSSH configuration changed during inspection.")
        if all(self.linked(keys) for keys, _ in owner_settings):
            return original, None, global_settings, owner_settings
        require(self.marker not in original.raw.splitlines(),
                "The existing Vincula OpenSSH entry requires inspection.")
        lines = original.raw.splitlines(keepends=True)
        candidates = [(len(lines), global_settings[0])]
        first = _account_scoped(lines)
        if first is not None and first < len(lines) and owner_settings[0][0] == owner_settings[1][0]:
            candidates.append((first, owner_settings[0][0]))
        for index, keys in candidates:
            candidate = self.candidate_bytes(original.raw, keys, index)
            with self.stage(candidate, original.acl) as staged:
                if self.verify(staged, global_settings, owner_settings):
                    require(_snapshot(self.config) == original, "The OpenSSH configuration changed during planning.")
                    return original, candidate, global_settings, owner_settings
        raise ValueError("Existing OpenSSH rules prevent a compatible per-account key file extension.")

    def plan(self):
        original, candidate, _, _ = self.prepare()
        return {"changed": False, "change_required": candidate is not None,
                "configuration_sha256": sha256(original.raw).hexdigest(),
                "owner": self.owner, "authorized_keys_file": self.key_file,
                "reload_performed": False}

    def install(self):
        with _lock(self.config.with_name(".vincula-openssh-setup.lock")):
            return self._install_locked()

    def _install_locked(self):
        original, candidate, global_settings, owner_settings = self.prepare()
        if candidate is None:
            return {"configured": True, "changed": False, "reload_performed": False}
        backup = self.config.with_name(".vincula-openssh-before-" + uuid4().hex)
        with self.stage(candidate, original.acl) as staged:
            staged_state = _snapshot(staged)
            require(_same_protection(staged_state.acl, original.acl), "The candidate would change OpenSSH file protection.")
            require(_snapshot(self.config) == original, "The OpenSSH configuration changed before installation.")
            try:
                _replace(self.config, staged, backup)
            except OSError:
                if not self.config.exists() and backup.exists() and _snapshot(backup).identity == original.identity:
                    storage.publish_new(backup, self.config)
                raise
            try:
                require(_snapshot(backup) == original, "An OpenSSH edit raced installation.")
                installed = _snapshot(self.config)
                require(installed.identity == staged_state.identity and installed.raw == staged_state.raw
                        and _same_protection(installed.acl, staged_state.acl)
                        and self.verify(self.config, global_settings, owner_settings),
                        "The installed OpenSSH configuration differs from the verified candidate.")
            except BaseException:
                current = _snapshot(self.config)
                require(current.identity == staged_state.identity and current.raw == staged_state.raw,
                        f"A concurrent OpenSSH edit prevented rollback. Inspect the original backup at {backup}.")
                require(_snapshot(backup).identity == original.identity, f"The OpenSSH backup at {backup} was replaced.")
                displaced = self.config.with_name(".vincula-openssh-rollback-" + uuid4().hex)
                _replace(self.config, backup, displaced)
                if _snapshot(displaced) == current:
                    displaced.unlink()
                raise
        return {"configured": True, "changed": True, "backup": str(backup), "reload_performed": False}


def _admin_paths(owner, *, release_files=()):
    import win32api
    import win32security
    import win32service
    import winreg
    from win32com.shell import shell, shellcon

    import core_service
    import desktop_security
    from desktop_install import InstallerWindowsSecurity

    require(re.fullmatch(r"[a-z0-9_][a-z0-9_.-]{0,62}", owner), "Use a lowercase local Windows account.")
    require(win32security.CheckTokenMembership(None, win32security.ConvertStringSidToSid(ADMINISTRATORS)),
            "Run the packaged OpenSSH setup from an administrator PowerShell.")
    name = f"{win32api.GetComputerName()}\\{owner}"
    sid, _, kind = win32security.LookupAccountName(None, name)
    require(kind == win32security.SidTypeUser, "Select a local Windows user profile.")
    identifier = win32security.ConvertSidToStringSid(sid)
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
            rf"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{identifier}",
            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as profile_key:
        profile, _ = winreg.QueryValueEx(profile_key, "ProfileImagePath")
    auth_file = Path(win32api.ExpandEnvironmentStrings(profile)) / "AppData/Local/Vincula-Jobs/core-authorized-keys"
    program_data = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, 0, 0))
    sshd = Path(win32api.GetSystemDirectory()) / "OpenSSH/sshd.exe"
    config = program_data / "ssh/sshd_config"
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        service = win32service.OpenService(manager, "sshd", win32service.SERVICE_QUERY_CONFIG)
        try:
            command = win32service.QueryServiceConfig(service)[3].strip()
        finally:
            service.Close()
    finally:
        manager.Close()
    command = re.sub(r"%(?:systemroot|windir)%", lambda _match: win32api.GetWindowsDirectory(),
                     command, flags=re.IGNORECASE)
    require(command.casefold() in {str(sshd).casefold(), f'"{sshd}"'.casefold()},
            "The sshd service uses a custom launch command. Check its effective configuration locally.")
    security = InstallerWindowsSecurity()
    trusted_installer, _, _ = win32security.LookupAccountName(None, r"NT SERVICE\TrustedInstaller")
    security.trusted = {SYSTEM, ADMINISTRATORS, win32security.ConvertSidToStringSid(trusted_installer)}
    sources = (sys.modules[__name__], parser, storage, core_service, desktop_security,
               sys.modules[InstallerWindowsSecurity.__module__])
    files = (config, sshd, Path(sys.executable), *(Path(source.__file__).absolute() for source in sources), *release_files)
    parents = set()
    for path in files:
        parent = path.parent
        if parent not in parents:
            storage._directory(parent)
            security.verify_parent(parent)
            parents.add(parent)
        info = storage._safe(path.lstat())
        require(stat.S_ISREG(info.st_mode), "Use protected regular installer and OpenSSH files.")
        security.verify_parent(path)
    for entry in sys.path:
        path = Path(entry)
        if path.is_dir():
            storage._directory(path)
            security.verify_parent(path)
    return Installer(owner, auth_file, config=config, sshd=sshd, program_data=program_data)


def main(argv=None):
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument("action", choices=("plan", "install"))
    command.add_argument("--owner", required=True, help="Local Windows worker account in lowercase.")
    args = command.parse_args(argv)
    try:
        require(sys.platform == "win32", "Use Win32 OpenSSH setup on Windows.")
        require(sys.flags.isolated and sys.flags.dont_write_bytecode, "Launch the administrator tool with Python -I -B.")
        installer = _admin_paths(args.owner)
        result = installer.plan() if args.action == "plan" else installer.install()
    except Exception as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
