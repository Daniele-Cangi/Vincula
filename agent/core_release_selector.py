# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Resolve the owner-selected release for a systemd worker and exec it as that owner."""

import argparse
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_install import absolute_path, canonical, release_manifest, require
import transfer_storage as storage


POINTER = "worker-release.json"
LIMIT = 16 * 1024


def selection(root):
    storage._directory(root, private=True)
    path = root / POINTER
    try:
        with storage._open(path, private=True) as stream:
            raw = stream.read(LIMIT + 1)
            identity = os.fstat(stream.fileno())
    except FileNotFoundError:
        require(not os.path.lexists(path), "The Core release reference could not be opened.")
        return None, None
    require(len(raw) <= LIMIT, "The Core release reference exceeds its byte limit.")
    value = json.loads(raw)
    require(isinstance(value, dict) and set(value) == {"directory", "manifest_sha256"}
            and canonical(value) == raw, "The Core release reference is invalid.")
    return value, identity


def entrypoint(root, baseline, value):
    if value is None:
        path = absolute_path(baseline)
        require(path.name == "jobs.py" and path.resolve(strict=True) == path,
                "The systemd worker baseline must be an unredirected jobs.py.")
        return path
    directory = absolute_path(value["directory"])
    require(not directory.is_relative_to(root), "The selected release must be separate from the live worker state.")
    storage._directory(directory, private=True)
    release_manifest(directory, value["manifest_sha256"])
    return directory / "agent/jobs.py"


def switch(root, expected, replacement):
    """Run while holding the maintenance worker lock."""
    path = root / POINTER
    current, info = selection(root)
    require(current == expected, "The selected Core release changed during activation.")
    if replacement == current:
        return
    if replacement is None:
        storage._unlink_owned(path, info)
    else:
        stage = root / (".release-reference-" + uuid4().hex)
        with storage._open(stage, create=True, private=True, write=True) as stream:
            owned = os.fstat(stream.fileno())
            try:
                stream.write(canonical(replacement))
                os.fsync(stream.fileno())
                if info is None:
                    storage.publish_new(stage, path)
                else:
                    require(os.path.samestat(info, path.lstat()), "The Core release reference was replaced.")
                    os.replace(stage, path)
            finally:
                if os.path.lexists(stage):
                    storage._unlink_owned(stage, owned)
    storage._sync_directory(root)
    require(selection(root)[0] == replacement, "The selected Core release could not be confirmed.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-job", type=Path, required=True)
    args = parser.parse_args(argv)
    require(os.getuid() == os.geteuid() and os.getuid() != 0, "Launch the Core worker as its existing unprivileged owner.")
    root = Path.home() / ".local/share/vincula-jobs"
    selected, _ = selection(root)
    job = entrypoint(root, args.baseline_job, selected)
    os.execv(sys.executable, [sys.executable, "-I", "-B", str(job), "worker"])


if __name__ == "__main__":
    main()
