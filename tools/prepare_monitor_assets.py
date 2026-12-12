#!/usr/bin/env python3
"""Stage pinned offline Windows Monitor assets from local release archives."""

import argparse
from contextlib import contextmanager, ExitStack
from hashlib import sha256, sha512
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory, TemporaryFile
from zipfile import ZipFile


ECHARTS_SHA512 = ("ab4c9a14f8200bd15476c587e1b95abd15859b176b22875b92828d02326e74023a0"
                  "80f6034fc47b55d917193447a9655964e32bc16243a46e4e87215a48c8764")
WEBVIEW2_SHA256 = "1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4"
PROMETHEUS_ARCHIVE_SHA256 = "425a8f6abe9c251f3534803b45db1af59bda57449e2c294df3250b78085546a8"


@contextmanager
def verified_archive(path, digest, algorithm=sha256):
    with TemporaryFile() as verified:
        actual = algorithm()
        size = 0
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(block)
                if size > 128 * 1024 * 1024:
                    raise ValueError(f"Monitor archive is too large: {path.name}")
                actual.update(block)
                verified.write(block)
        if actual.hexdigest() != digest:
            raise ValueError(f"Checksum mismatch: {path.name}")
        verified.seek(0)
        yield verified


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
    requested = args.destination
    destination = requested.parent.resolve(strict=True) / requested.name
    if not requested.name or requested.name in {".", ".."} or destination.exists() or destination.is_symlink():
        parser.error("Choose a new directory for the Monitor assets.")
    with TemporaryDirectory(prefix=".vincula-monitor-", dir=destination.parent) as temporary, ExitStack() as archives:
        echarts = archives.enter_context(verified_archive(args.echarts, ECHARTS_SHA512, sha512))
        webview = archives.enter_context(verified_archive(args.webview2, WEBVIEW2_SHA256))
        prometheus = archives.enter_context(verified_archive(
            args.prometheus, PROMETHEUS_ARCHIVE_SHA256)) if args.prometheus else None
        stage = Path(temporary) / "monitor"
        stage.mkdir()
        stage_assets(stage, echarts, webview, prometheus)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("The Monitor destination became occupied during staging.")
        stage.rename(destination)


def stage_assets(root, echarts, webview, prometheus):
    source = Path(__file__).resolve().parents[1] / "monitor"
    for name in ("index.html", "dashboard.css", "dashboard.js"):
        write(root, name, (source / name).read_bytes())
    with tarfile.open(fileobj=echarts, mode="r:gz") as archive:
        for name in ("dist/echarts.min.js", "LICENSE", "NOTICE"):
            with archive.extractfile("package/" + name) as member:
                write(root, "vendor/" + Path(name).name, member.read())
    with ZipFile(webview) as archive:
        for architecture in ("x64", "x86"):
            for name in ("Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll"):
                write(root, f"webview2/{architecture}/{name}", archive.read(f"lib/net462/{name}"))
            write(root, f"webview2/{architecture}/WebView2Loader.dll",
                  archive.read(f"runtimes/win-{architecture}/native/WebView2Loader.dll"))
        write(root, "webview2/LICENSE.txt", archive.read("LICENSE.txt"))
    if prometheus is not None:
        with ZipFile(prometheus) as archive:
            for name in ("prometheus.exe", "LICENSE", "NOTICE"):
                write(root, "prometheus/" + name, archive.read(f"prometheus-3.13.7.windows-amd64/{name}"))


if __name__ == "__main__":
    main()
