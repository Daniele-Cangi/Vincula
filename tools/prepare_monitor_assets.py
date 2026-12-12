#!/usr/bin/env python3
"""Stage pinned offline Windows Monitor assets from local release archives."""

import argparse
from hashlib import sha256, sha512
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from zipfile import ZipFile


def verify(path, digest, algorithm=sha256):
    with path.open("rb") as stream:
        actual = algorithm()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            actual.update(block)
    if actual.hexdigest() != digest:
        raise ValueError(f"Checksum mismatch: {path.name}")


def write(directory, relative, data):
    path = directory / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--echarts", type=Path, required=True)
    parser.add_argument("--webview2", type=Path, required=True)
    parser.add_argument("--prometheus", type=Path)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    verify(args.echarts, "ab4c9a14f8200bd15476c587e1b95abd15859b176b22875b92828d02326e74023a080f6034fc47b55d917193447a9655964e32bc16243a46e4e87215a48c8764", sha512)
    verify(args.webview2, "1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4")
    if args.prometheus:
        verify(args.prometheus, "425a8f6abe9c251f3534803b45db1af59bda57449e2c294df3250b78085546a8")

    requested = args.destination
    destination = requested.parent.resolve(strict=True) / requested.name
    if not requested.name or requested.name in {".", ".."} or destination.exists() or destination.is_symlink():
        parser.error("Choose a new directory for the Monitor assets.")
    with TemporaryDirectory(prefix=".vincula-monitor-", dir=destination.parent) as temporary:
        stage = Path(temporary) / "monitor"
        stage.mkdir()
        stage_assets(stage, args)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("The Monitor destination became occupied during staging.")
        stage.rename(destination)


def stage_assets(root, args):
    source = Path(__file__).resolve().parents[1] / "monitor"
    for name in ("index.html", "dashboard.css", "dashboard.js"):
        write(root, name, (source / name).read_bytes())
    with tarfile.open(args.echarts, "r:gz") as archive:
        for name in ("dist/echarts.min.js", "LICENSE", "NOTICE"):
            with archive.extractfile("package/" + name) as member:
                write(root, "vendor/" + Path(name).name, member.read())
    with ZipFile(args.webview2) as archive:
        for architecture in ("x64", "x86"):
            for name in ("Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll"):
                write(root, f"webview2/{architecture}/{name}", archive.read(f"lib/net462/{name}"))
            write(root, f"webview2/{architecture}/WebView2Loader.dll",
                  archive.read(f"runtimes/win-{architecture}/native/WebView2Loader.dll"))
        write(root, "webview2/LICENSE.txt", archive.read("LICENSE.txt"))
    if args.prometheus:
        with ZipFile(args.prometheus) as archive:
            for name in ("prometheus.exe", "LICENSE", "NOTICE"):
                write(root, "prometheus/" + name, archive.read(f"prometheus-3.13.7.windows-amd64/{name}"))


if __name__ == "__main__":
    main()
