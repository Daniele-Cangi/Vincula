# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Link the Core authorization file to the selected Linux OpenSSH account."""

import ctypes
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
from tempfile import mkstemp

import core_service
import transfer_storage


DEFAULT_KEYS = (".ssh/authorized_keys", ".ssh/authorized_keys2")
DIRECTIVE = re.compile(r"^debug3: .+ setting AuthorizedKeysFile\s+(.+)$", re.IGNORECASE | re.MULTILINE)
KEYS_PREFIX = "authorizedkeysfile "
MAX_CONFIG = 1024 * 1024
AT_FDCWD = -100
RENAME_EXCHANGE = 2
require = core_service.require


def _snapshot(path, uid):
    with transfer_storage._open(path) as stream:
        fd = stream.fileno()
        info = os.fstat(fd)
        require(info.st_uid == uid and info.st_nlink == 1 and not info.st_mode & 0o022,
                "OpenSSH configuration is not protected.")
        raw = stream.read(MAX_CONFIG + 1)
        require(len(raw) <= MAX_CONFIG and b"\x00" not in raw, "OpenSSH configuration exceeds its supported bound.")
        attrs = {name: os.getxattr(fd, name) for name in os.listxattr(fd)}
        after = os.fstat(fd)
        require(info.st_size == after.st_size and info.st_ctime_ns == after.st_ctime_ns,
                "OpenSSH configuration changed during inspection.")
    return raw, (info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), attrs


def _swap(first, second):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    require(rename is not None, "Atomic OpenSSH configuration exchange is unavailable.")
    if rename(AT_FDCWD, os.fsencode(first), AT_FDCWD, os.fsencode(second), RENAME_EXCHANGE) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _key_paths(lines, trace):
    values = [line.removeprefix(KEYS_PREFIX) for line in lines if line.startswith(KEYS_PREFIX)]
    require(len(values) == 1, "OpenSSH did not report the effective authorized key files.")
    value = values[0]
    if value == "none":
        return ()
    # OpenSSH's effective dump joins paths with spaces, while its parser
    # trace retains quoting. Reuse the exact tokens rather than guessing
    # where a path containing spaces begins or ends.
    candidates = set()
    for raw in DIRECTIVE.findall(trace):
        parsed = tuple(shlex.split(raw, comments=True, posix=True))
        if " ".join(parsed) == value:
            candidates.add(parsed)
    if not candidates and value == " ".join(DEFAULT_KEYS):
        return DEFAULT_KEYS
    require(len(candidates) == 1, "The existing OpenSSH key paths could not be preserved exactly.")
    return candidates.pop()


def _quote(value):
    require(value and value.isprintable(), "An existing key path cannot be represented in OpenSSH configuration.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Installer:
    def __init__(self, owner, authorization_file, *, _config=Path("/etc/ssh/sshd_config"),
                 _sshd=Path("/usr/sbin/sshd"), _uid=0, _trust=core_service.root_owned):
        require(isinstance(owner, str) and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}\$?", owner),
                "Select a literal Linux worker account for OpenSSH.")
        authorization_file = Path(authorization_file)
        require(authorization_file.is_absolute() and ".." not in authorization_file.parts
                and str(authorization_file).isprintable(), "Use a literal absolute managed key path.")
        self.owner = owner
        self.key_file = str(authorization_file).replace("%", "%%")
        self.config = _config
        self.sshd = _sshd
        self.uid = _uid
        self.trust = _trust
        self.marker = f"# Vincula Core OpenSSH account {owner}".encode("ascii")
        self.connection = f"user={owner},host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"

    def _invoke(self, config, *args):
        result = subprocess.run([str(self.sshd), *args, "-f", str(config)], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15, env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C"})
        require(result.returncode == 0, "OpenSSH rejected the selected configuration.")
        require(len(result.stdout) <= MAX_CONFIG and len(result.stderr) <= 8 * MAX_CONFIG,
                "OpenSSH diagnostics exceed their supported bound.")
        return result.stdout.decode("utf-8").splitlines(), result.stderr.decode("utf-8")

    def _effective(self, config, *, owner=False):
        args = ["-T", "-ddd"]
        if owner:
            args += ["-C", self.connection]
        lines, trace = self._invoke(config, *args)
        return _key_paths(lines, trace), [line for line in lines if not line.startswith(KEYS_PREFIX)]

    def _read(self):
        self.trust(self.config)
        self.trust(self.sshd.parent)
        self.trust(self.sshd.resolve(strict=True))
        original = _snapshot(self.config, self.uid)
        self._invoke(self.config, "-t")
        global_settings = self._effective(self.config)
        owner_settings = self._effective(self.config, owner=True)
        require(_snapshot(self.config, self.uid) == original, "OpenSSH configuration changed during inspection.")
        return original, global_settings, owner_settings

    def _candidate(self, original, global_settings, owner_settings):
        if self.key_file in owner_settings[0]:
            return None
        require(self.marker not in original[0].splitlines(), "An existing Vincula OpenSSH entry requires inspection.")
        # Append an account match after all existing rules. Earlier effective
        # Match rules retain OpenSSH's first-match priority.
        paths = (*global_settings[0], self.key_file)
        text = f"Match User {self.owner}\n    AuthorizedKeysFile " + " ".join(map(_quote, paths)) + "\n"
        separator = b"" if original[0].endswith(b"\n") else b"\n"
        return original[0] + separator + b"\n" + self.marker + b"\n" + text.encode("utf-8")

    def _verify(self, config, global_settings, owner_settings):
        self._invoke(config, "-t")
        require(self._effective(config) == global_settings, "The candidate changes global OpenSSH settings.")
        current = self._effective(config, owner=True)
        require(current == ((*owner_settings[0], self.key_file), owner_settings[1]),
                "An existing OpenSSH Match prevents a compatible key file extension.")

    def _stage(self, original, content):
        fd, name = mkstemp(prefix=".vincula-openssh-before-", dir=self.config.parent)
        path = Path(name)
        try:
            with os.fdopen(fd, "wb") as stream:
                _, _, owner, group, mode = original[1]
                info = os.fstat(stream.fileno())
                if (info.st_uid, info.st_gid) != (owner, group):
                    os.fchown(stream.fileno(), owner, group)
                os.fchmod(stream.fileno(), mode)
                for name, value in original[2].items():
                    os.setxattr(stream.fileno(), name, value)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink()
            raise
        return path

    def plan(self):
        original, global_settings, owner_settings = self._read()
        candidate = self._candidate(original, global_settings, owner_settings)
        if candidate is not None:
            stage = self._stage(original, candidate)
            try:
                self._verify(stage, global_settings, owner_settings)
            finally:
                stage.unlink()

    def install(self):
        import fcntl

        require(os.geteuid() == self.uid, "OpenSSH installation requires the trusted installer account.")
        self.trust(self.config.parent)
        lock = self.config.parent / ".vincula-openssh-setup.lock"
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == self.uid and info.st_nlink == 1
                    and not info.st_mode & 0o077, "Unsafe OpenSSH installer lock.")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self._install_locked()
        finally:
            os.close(fd)

    def _install_locked(self):
        original, global_settings, owner_settings = self._read()
        candidate = self._candidate(original, global_settings, owner_settings)
        if candidate is None:
            return {"configured": True, "changed": False, "reload_performed": False}
        stage = self._stage(original, candidate)
        exchanged = False
        try:
            installed = _snapshot(stage, self.uid)
            require(installed[1][2:] == original[1][2:] and installed[2] == original[2],
                    "OpenSSH file protections would change.")
            self._verify(stage, global_settings, owner_settings)
            require(_snapshot(self.config, self.uid) == original, "OpenSSH configuration changed before installation.")
            _swap(stage, self.config)
            exchanged = True
            try:
                require(_snapshot(stage, self.uid) == original, "An OpenSSH edit raced installation.")
                self._verify(self.config, global_settings, owner_settings)
                transfer_storage._sync_directory(self.config.parent)
            except BaseException:
                require(_snapshot(self.config, self.uid) == installed,
                        "A concurrent OpenSSH edit prevented automatic rollback.")
                _swap(stage, self.config)
                exchanged = False
                transfer_storage._sync_directory(self.config.parent)
                raise
            return {"configured": True, "changed": True, "backup": str(stage), "reload_performed": False}
        finally:
            if not exchanged:
                stage.unlink(missing_ok=True)
