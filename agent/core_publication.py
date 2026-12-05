# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Publish verified Core helpers while worker admission and custody are held."""

import base64
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from core_maintenance import read_record
import core_upgrade
import jobs
from linux_install import publish_record, release_manifest, require
import transfer_storage as storage


MAX_HELPER_BYTES = 1024 * 1024


def _read(stream):
    raw = stream.read(MAX_HELPER_BYTES + 1)
    require(len(raw) <= MAX_HELPER_BYTES, "The Core helper exceeds its byte limit.")
    return raw


def _snapshot(path):
    before = path.lstat()
    with core_upgrade._read_runtime_file(path) as stream:
        info = os.fstat(stream.fileno())
        raw = _read(stream)
        if jobs.WINDOWS:
            import win32security as security

            descriptor = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, 0x17)
            protection = {"sddl": security.ConvertSecurityDescriptorToStringSecurityDescriptor(descriptor, 1, 0x17)}
        else:
            xattrs = {name: base64.b64encode(os.getxattr(stream.fileno(), name)).decode("ascii")
                      for name in sorted(os.listxattr(stream.fileno()))}
            protection = {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode), "xattrs": xattrs}
        current = path.lstat()
        require(os.path.samestat(before, info) and os.path.samestat(info, current)
                and current.st_nlink == 1 and len(raw) == current.st_size
                and (before.st_mtime_ns, before.st_ctime_ns) == (current.st_mtime_ns, current.st_ctime_ns),
                "The installed helper changed while being inspected.")
    return {"identity": [str(info.st_dev), str(info.st_ino)], "sha256": sha256(raw).hexdigest(),
            "protection": protection}, raw


def _create_windows_stage(path, protection):
    import msvcrt
    import pywintypes
    import win32con
    import win32file
    import win32security as security

    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.bInheritHandle = False
    attributes.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(protection["sddl"], 1)
    control, _ = attributes.SECURITY_DESCRIPTOR.GetSecurityDescriptorControl()
    # CreateFile can copy inherited ACEs without setting SE_DACL_AUTO_INHERITED.
    # Reapply that DACL on the original handle so NTFS records inheritance.
    inherits = bool(control & 0x0400 and not control & 0x1000)  # AUTO_INHERITED, PROTECTED
    access = win32con.GENERIC_READ | win32con.GENERIC_WRITE
    if inherits:
        access |= win32con.WRITE_DAC
    sharing = win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE
    try:
        handle = win32file.CreateFile(str(path), access, sharing,
                                      attributes, win32con.CREATE_NEW, 0x00200000, None)  # OPEN_REPARSE_POINT
    except pywintypes.error as error:
        raise OSError(0, error.strerror, str(path), error.winerror) from error
    try:
        descriptor = msvcrt.open_osfhandle(int(handle), os.O_BINARY | os.O_RDWR)
    except BaseException:
        handle.Close()
        raise
    native_handle = handle.Detach()
    created = None
    try:
        try:
            created = os.fstat(descriptor)
            if inherits:
                security.SetSecurityInfo(native_handle, security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION,
                                         None, None, attributes.SECURITY_DESCRIPTOR.GetSecurityDescriptorDacl(), None)
            return created
        finally:
            os.close(descriptor)
    except BaseException as error:
        if created is not None:
            storage._unlink_owned(path, created)
        if isinstance(error, pywintypes.error):
            raise OSError(0, error.strerror, str(path), error.winerror) from error
        raise


def _set_posix_protection(stream, protection):
    descriptor = stream.fileno()
    info = os.fstat(descriptor)
    if (info.st_uid, info.st_gid) != (protection["uid"], protection["gid"]):
        os.fchown(descriptor, protection["uid"], protection["gid"])
    os.fchmod(descriptor, protection["mode"])
    for name in set(os.listxattr(descriptor)) - set(protection["xattrs"]):
        os.removexattr(descriptor, name)
    for name, value in protection["xattrs"].items():
        os.setxattr(descriptor, name, base64.b64decode(value, validate=True))


def _empty_stage(root, protection):
    path = root / (".core-helper-" + uuid4().hex)
    created = None
    try:
        with storage._open(path, create=True, private=True, write=True) as stream:
            created = os.fstat(stream.fileno())
            if not jobs.WINDOWS:
                _set_posix_protection(stream, protection)
        if jobs.WINDOWS and _snapshot(path)[0]["protection"] != protection:
            # Reassigning an existing DACL can change its auto-inheritance flags.
            storage._unlink_owned(path, created)
            created = None
            created = _create_windows_stage(path, protection)
        proof, _ = _snapshot(path)
        require(proof["identity"] == [str(created.st_dev), str(created.st_ino)]
                and proof["protection"] == protection, "The staged helper protection differs.")
        return path, created
    except BaseException:
        if created is not None:
            storage._unlink_owned(path, created)
        raise


def probe_protection(root, manifest):
    checked, blocked = [], {}
    for name in sorted(jobs.HELPERS):
        proof, _ = _snapshot(root / name)
        if proof["sha256"] == manifest["files"]["agent/" + name]["sha256"]:
            continue
        try:
            path, info = _empty_stage(root, proof["protection"])
        except (OSError, ValueError) as error:
            blocked[name] = getattr(error, "winerror", None) or error.args[0]
        else:
            storage._unlink_owned(path, info)
            checked.append(name)
    if checked or blocked:
        storage._sync_directory(root)
    return {"checked": checked, "blocked": blocked}


def _write(stream, raw):
    require(stream.write(raw) == len(raw), "The complete helper could not be written.")
    os.fsync(stream.fileno())


def _replace(source, target):
    if jobs.WINDOWS:
        import win32file

        win32file.MoveFileEx(str(source), str(target), 0x1 | 0x8)  # Replace, write through.
    else:
        os.replace(source, target)
    storage._sync_directory(target.parent)


def _stage(root, raw, expected, protection):
    require(sha256(raw).hexdigest() == expected, "The approved helper bytes changed.")
    path, created = _empty_stage(root, protection)
    try:
        with storage._open(path, private=jobs.WINDOWS, write=True) as stream:
            require(os.path.samestat(os.fstat(stream.fileno()), created), "The empty helper stage changed.")
            _write(stream, raw)
        snapshot, _ = _snapshot(path)
        require(snapshot["sha256"] == expected and snapshot["protection"] == protection, "The helper stage changed.")
        return path, snapshot
    except BaseException:
        storage._unlink_owned(path, created)
        raise


def _stage_record(root, record):
    path = Path(record["path"])
    require(path.parent == root and re.fullmatch(r"\.core-helper-[0-9a-f]{32}", path.name),
            "The helper stage points outside the current runtime.")
    return path, record["proof"]


def read_publication(fence, commit, original_pins):
    journal = read_record(fence.directory, "helpers-intent.json", optional=True)
    if journal is None:
        return None
    before = journal["before"]
    require(journal["source_commit"] == commit and {name: proof["sha256"] for name, proof in before.items()} == original_pins
            and set(journal["staged"]) <= set(before), "The helper publication belongs to another operation.")
    staged = {name: _stage_record(fence.root, receipt) for name, receipt in journal["staged"].items()}
    require(all(proof["protection"] == before[name]["protection"] and proof["sha256"] != before[name]["sha256"]
                for name, (_, proof) in staged.items()), "The candidate stage differs from the original publication.")
    return before, staged


def _restoration_stage(fence, name, before):
    record = read_record(fence.directory, name + ".restore.json", optional=True)
    if record is None:
        return None
    pending = _stage_record(fence.root, record)
    require(all(pending[1][key] == before[key] for key in ("sha256", "protection")),
            f"The restoration stage for {name} differs from the original helper.")
    return pending


def restore_locked(fence, commit, before, staged):
    """Run with the original admission fence and worker lock held."""
    root, directory = fence.root, fence.directory
    restoring = {}
    for name in staged:
        stage = _restoration_stage(fence, name, before[name])
        if stage is not None:
            restoring[name] = stage
    for path, proof in (*staged.values(), *restoring.values()):
        if os.path.lexists(path):
            require(_snapshot(path)[0] == proof, "A recorded helper stage was replaced.")
    current = {}
    for name, original in before.items():
        proof, _ = _snapshot(root / name)
        expected = [original] if name not in staged else [original, staged[name][1]]
        if name in restoring:
            expected = [staged[name][1], restoring[name][1]]
        require(proof in expected, f"The helper {name} has an unrecognized file or security descriptor.")
        current[name] = proof
    for name in sorted(staged, key=lambda name: (name == "jobs.py", name), reverse=True):
        if current[name] == before[name]:
            continue
        if name not in restoring:
            with storage._open(directory / (name + ".before"), private=True) as stream:
                raw = _read(stream)
            path, proof = _stage(root, raw, before[name]["sha256"], before[name]["protection"])
            storage._sync_directory(root)
            publish_record(directory / (name + ".restore.json"), {"path": str(path), "proof": proof})
            restoring[name] = (path, proof)
        path, proof = restoring[name]
        if current[name] != proof:
            target = root / name
            require(_snapshot(target)[0] == current[name] and _snapshot(path)[0] == proof,
                    "A helper changed before restoration.")
            _replace(path, target)
    for name, original in before.items():
        expected = restoring[name][1] if name in restoring else original
        require(_snapshot(root / name)[0] == expected, f"The restored helper {name} differs from the backup.")
    for path, proof in staged.values():
        if os.path.lexists(path):
            require(_snapshot(path)[0] == proof, "A remaining helper stage has changed.")
            path.unlink()
    storage._sync_directory(root)
    result = {"version": 2, "restored": sorted(restoring), "source_commit": commit}
    publish_record(directory / "helpers-restored.json", result)
    return result


class HelperPublication:
    """Keep the original byte images and restore only known replacements."""

    def __init__(self, fence, release, receipt):
        require(receipt["status"] == "staged" and not receipt["activated"],
                "Use the receipt for an approved staged release.")
        rehearse = receipt["rehearsal"]
        require(fence.record is not None and
                [receipt["database_identity"][field] for field in ("dev", "ino")] == fence.record["database_identity"]
                and rehearse["state_id"] == fence.record["state_id"]
                and rehearse["worker_generation"] == fence.record["original_generation"]
                and rehearse["added_schema"] == fence.record.get("added_schema", []),
                "The rehearsal belongs to another database or worker generation.")
        self.fence = fence
        self.root, self.directory = fence.root, fence.directory
        self.release = Path(release)
        self.manifest = release_manifest(self.release, receipt["artifact_sha256"])
        require(self.manifest["source_commit"] == receipt["source_commit"], "The approved release changed.")
        self.old = receipt["installed_helpers"].copy()
        require(set(self.old) == set(jobs.HELPERS), "The installed helper census differs from the rehearsal.")
        self.original = {}
        self.staged = {}

    def _known_postimages(self):
        current = {}
        for name, original in self.original.items():
            proof, _ = _snapshot(self.root / name)
            staged = self.staged.get(name)
            require(proof == original or staged is not None and proof == staged[1],
                    f"The helper {name} has an unrecognized file or security descriptor.")
            current[name] = proof
        return current

    def _restore_locked(self):
        return restore_locked(self.fence, self.manifest["source_commit"], self.original, self.staged)

    def restore(self):
        require(self.original and (self.directory / "helpers-intent.json").is_file(), "Use the original helper publication.")
        with self.fence.hold_for_publication():
            return self._restore_locked()

    def publish(self):
        require(not self.original and not os.path.lexists(self.directory / "helpers-intent.json"),
                "Use a new receipt directory for helper publication.")
        with self.fence.hold_for_publication():
            # Keep the entrypoint until last so its imports are already in place.
            order = sorted(self.old, key=lambda name: (name == "jobs.py", name))
            for name in order:
                target = self.root / name
                proof, backup = _snapshot(target)
                require(proof["sha256"] == self.old[name], f"The helper {name} changed after rehearsal.")
                self.original[name] = proof
                digest = self.manifest["files"]["agent/" + name]["sha256"]
                if digest != proof["sha256"]:
                    with storage._open(self.directory / (name + ".before"), create=True, private=True, write=True) as stream:
                        _write(stream, backup)
                    with storage._open(self.release / "agent" / name) as stream:
                        self.staged[name] = _stage(self.root, _read(stream), digest, proof["protection"])
            storage._sync_directory(self.root)
            publish_record(self.directory / "helpers-intent.json", {
                "source_commit": self.manifest["source_commit"], "before": self.original,
                "staged": {name: {"path": str(path), "proof": proof} for name, (path, proof) in self.staged.items()}})
            try:
                self._known_postimages()
                for name, (path, staged) in self.staged.items():
                    target = self.root / name
                    require(_snapshot(target)[0] == self.original[name] and _snapshot(path)[0] == staged,
                            "A staged or installed helper changed before publication.")
                    _replace(path, target)
                current = self._known_postimages()
                require(all(current[name] == proof for name, (_, proof) in self.staged.items()),
                        "A published helper differs from its stage.")
                result = {"published": list(self.staged), "source_commit": self.manifest["source_commit"]}
                publish_record(self.directory / "helpers-published.json", result)
            except Exception:
                self._restore_locked()
                raise
        return result
