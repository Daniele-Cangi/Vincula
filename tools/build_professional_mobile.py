#!/usr/bin/env python3
"""Build a single Vincula Professional desktop/Android test archive."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile
from build_core_release import git, manifest_bytes, regular_entries, release_entries

ROOT = Path(__file__).resolve().parents[1]


def artifact_path(root, supplied, pattern):
    path = (root / supplied).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file() or not re.fullmatch(pattern, path.name):
        raise ValueError(f"Unexpected artifact: {path.name}")
    return path


def android(build_tools, apk):
    build_tools = build_tools.resolve(strict=True)
    suffix = ".exe" if os.name == "nt" else ""
    signer = build_tools / ("apksigner.bat" if os.name == "nt" else "apksigner")
    subprocess.run([str(signer), "verify", str(apk.resolve())], check=True)
    badging = subprocess.check_output(
        [str(build_tools / ("aapt2" + suffix)), "dump", "badging", str(apk.resolve())], text=True,
        encoding="utf-8")
    if not re.search(r"^package: name='org\.noemetra\.vincula\.mobile' ", badging, re.MULTILINE):
        raise ValueError("The Android artifact is not Vincula Mobile.")
    return "application-debuggable" in badging


def build(args):
    revision = git(ROOT, "resolve", "HEAD").decode("ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{40}", args.mobile_revision):
        raise ValueError("A full Mobile Git commit is required.")
    root = args.artifact_root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Artifact root must be a directory.")
    apk_path = artifact_path(root, args.apk, r".+\.apk")
    discovery = artifact_path(root, args.discovery, r"vincula_discovery-.+-py3-none-any\.whl")
    mobile = artifact_path(root, args.mobile, r"vincula_mobile_adapter-.+-py3-none-any\.whl")
    apk = apk_path.read_bytes()
    debug = android(args.build_tools, apk_path)
    if apk_path.read_bytes() != apk:
        raise ValueError("The Android artifact changed during signature verification.")
    manifest = {"schema_version": 1, "core_revision": revision, "mobile_revision": args.mobile_revision,
                "android_debug": debug, "files": {}}
    output = args.output.resolve()
    if output.suffix != ".zip":
        raise ValueError("Output must be a ZIP file.")
    if output.exists():
        raise ValueError("The output archive already exists.")
    payloads = {
        "android/Vincula-Mobile.apk": apk,
        "wheels/" + discovery.name: discovery.read_bytes(),
        "wheels/" + mobile.name: mobile.read_bytes(),
    }
    core = {name: git(ROOT, "blob", object_id) for name, object_id in release_entries(ROOT, revision)}
    payloads.update(core)
    payloads.update(("core/" + name, data) for name, data in core.items())
    payloads["core/_release-manifest.json"] = manifest_bytes(revision, {
        name: {"sha256": sha256(data).hexdigest(), "bytes": len(data)} for name, data in core.items()})
    redirects = {"tools/professional_mobile_bundle.py": "vincula.py",
                 "docs/professional-mobile-package.md": "README.md"}
    for name, object_id in regular_entries(git(ROOT, "professional-tree", revision)):
        payloads[redirects.get(name, name)] = git(ROOT, "blob", object_id)
    if not set(redirects.values()) <= payloads.keys():
        raise ValueError("The selected revision is missing the package entrypoint or instructions.")
    manifest["files"] = {name: {"sha256": sha256(data).hexdigest()} for name, data in sorted(payloads.items())}
    with output.open("xb") as target:
        try:
            with ZipFile(target, "w", ZIP_DEFLATED, compresslevel=3) as bundle:
                for name, data in sorted(payloads.items()):
                    bundle.writestr(name, data)
                bundle.writestr("_release-manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        except Exception:
            target.close()
            output.unlink()
            raise
    digest = sha256()
    with output.open("rb") as source_file:
        while chunk := source_file.read(1024 * 1024):
            digest.update(chunk)
    return {"archive": str(output), "sha256": digest.hexdigest(), "android_debug": debug}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("artifact-root", "apk", "mobile", "discovery", "build-tools", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    parser.add_argument("--mobile-revision", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(build(args)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
