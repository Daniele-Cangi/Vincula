#!/usr/bin/env python3
"""Build a single Vincula Professional desktop/Android test archive."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def artifact(path, pattern):
    if not path.is_file() or not re.fullmatch(pattern, path.name):
        raise ValueError(f"Unexpected artifact: {path.name}")
    return path.read_bytes()


def android(build_tools, apk):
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
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not re.fullmatch(r"[a-f0-9]{40}", args.mobile_revision):
        raise ValueError("A full Mobile Git commit is required.")
    source = subprocess.check_output([
        "git", "archive", "--format=zip", revision, "agent", "outputs", "LICENSE",
        "tools/professional_mobile_bundle.py", "docs/professional-mobile-package.md"], cwd=ROOT)
    debug = android(args.build_tools, args.apk)
    manifest = {"schema_version": 1, "core_revision": revision, "mobile_revision": args.mobile_revision,
                "android_debug": debug, "files": {}}
    output = args.output.resolve()
    if output.suffix != ".zip":
        raise ValueError("Output must be a ZIP file.")
    if output.exists():
        raise ValueError("The output archive already exists.")
    payloads = {
        "android/Vincula-Mobile.apk": artifact(args.apk, r".+\.apk"),
        "wheels/" + args.discovery.name: artifact(args.discovery, r"vincula_discovery-.+-py3-none-any\.whl"),
        "wheels/" + args.mobile.name: artifact(args.mobile, r"vincula_mobile_adapter-.+-py3-none-any\.whl"),
    }
    with ZipFile(BytesIO(source)) as files:
        for name in files.namelist():
            if name.startswith("agent/") and not Path(name).name.startswith("test_") and not name.endswith("/"):
                payloads[name] = files.read(name)
            if name.startswith("outputs/") and not name.endswith("/"):
                payloads[name] = files.read(name)
        payloads["LICENSE"] = files.read("LICENSE")
        payloads["vincula.py"] = files.read("tools/professional_mobile_bundle.py")
        payloads["README.md"] = files.read("docs/professional-mobile-package.md")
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
    for argument in ("apk", "mobile", "discovery", "build-tools", "output"):
        parser.add_argument("--" + argument, type=Path, required=True)
    parser.add_argument("--mobile-revision", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(build(args)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
