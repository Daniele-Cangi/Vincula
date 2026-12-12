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
KEYS_TRACE = re.compile(r":[0-9]+ setting[ \t]+AuthorizedKeysFile(?=[ \t])", re.IGNORECASE | re.ASCII)
KEYS_PREFIX = "authorizedkeysfile "
MAX_CONFIG = 1024 * 1024
SSH_SERVICE = "ssh.service"
SYSTEMCTL = Path("/usr/bin/systemctl")
SSH_DEFAULTS = Path("/etc/default/ssh")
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


def _key_path_setting(line):
    return line[:len(KEYS_PREFIX)].lower() == KEYS_PREFIX


def _key_paths(lines, trace):
    values = [line[len(KEYS_PREFIX):] for line in lines if _key_path_setting(line)]
    require(len(values) == 1, "OpenSSH did not report the effective authorized key files.")
    value = values[0]
    if value == "none":
        return ()
    # OpenSSH's effective dump joins paths with spaces, while its parser
    # trace retains quoting. Reuse the exact tokens rather than guessing
    # where a path containing spaces begins or ends.
    candidates = set()
    for line in trace.splitlines():
        if line[:8].lower() != "debug3: ":
            continue
        setting = KEYS_TRACE.search(line, 8)
        if not setting:
            continue
        parsed = tuple(shlex.split(line[setting.end():], comments=True, posix=True))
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
        return _key_paths(lines, trace), [line for line in lines if not _key_path_setting(line)]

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

    def install(self, *, reload_listener=False):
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
            result = self._install_locked()
            if reload_listener:
                status = self._reload_listener()
                result.update(reload_status=status, reload_performed=status == "reloaded")
            return result
        finally:
            os.close(fd)

    def _systemctl(self, *args):
        return subprocess.run([str(SYSTEMCTL), *args, SSH_SERVICE], stdin=subprocess.DEVNULL,
                              capture_output=True, check=True, timeout=15,
                              env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C"}).stdout.decode("utf-8")

    def _reload_listener(self):
        # A custom reload handler may stop sessions or act on a different configuration.
        keys = ("Id,LoadState,ActiveState,CanReload,NeedDaemonReload,FragmentPath,DropInPaths,"
                "ExecStart,ExecReload,Environment,EnvironmentFiles,PassEnvironment")
        try:
            self.trust(SYSTEMCTL)
            output = self._systemctl("show", "-p", keys)
            settings = {}
            for line in output.splitlines():
                key, separator, value = line.partition("=")
                if separator:
                    settings.setdefault(key, []).append(value)
            if settings.get("ActiveState") == ["inactive"]:
                return "inactive"
            expected = {"Id": SSH_SERVICE, "LoadState": "loaded", "ActiveState": "active",
                        "CanReload": "yes", "NeedDaemonReload": "no", "DropInPaths": "",
                        "Environment": "", "PassEnvironment": "",
                        "EnvironmentFiles": "/etc/default/ssh (ignore_errors=yes)"}
            fragment, = settings.get("FragmentPath", ("",))
            if (self.config != Path("/etc/ssh/sshd_config") or self.sshd != Path("/usr/sbin/sshd")
                    or not all(settings.get(key) == [value] for key, value in expected.items())
                    or fragment not in ("/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service")):
                return "manual"
            signal_program = self._reload_program(settings)
            if signal_program is None:
                return "manual"
            self.trust(Path(fragment).resolve(strict=True))
            for program in (self.sshd, signal_program):
                self.trust(Path(program).resolve(strict=True))
            if os.path.lexists(SSH_DEFAULTS):
                self.trust(SSH_DEFAULTS)
                defaults, _, _ = _snapshot(SSH_DEFAULTS, self.uid)
                if any(line not in (b"SSHD_OPTS=", b'SSHD_OPTS=""', b"SSHD_OPTS=''")
                       for line in map(bytes.strip, defaults.splitlines()) if line and not line.startswith(b"#")):
                    return "manual"
            _, _, owner_settings = self._read()
            require(self.key_file in owner_settings[0], "The managed OpenSSH key file is no longer configured.")
            self._systemctl("reload")
            return "reloaded"
        except (OSError, ValueError, subprocess.SubprocessError):
            return "unconfirmed"

    @staticmethod
    def _reload_program(settings):
        start = "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ;"
        check = "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t ; ignore_errors=no ;"
        actions = settings.get("ExecReload", [])
        starts = settings.get("ExecStart", [])
        if len(starts) != 1 or len(actions) != 2 or not starts[0].startswith(start) or not actions[0].startswith(check):
            return None
        for program in ("/bin/kill", "/usr/bin/kill"):
            if actions[1].startswith(f"{{ path={program} ; argv[]={program} -HUP $MAINPID ; ignore_errors=no ;"):
                return program
        return None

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
