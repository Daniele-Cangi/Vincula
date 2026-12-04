#!/usr/bin/env python3
"""Entrypoint of the extracted Core and Mobile package."""

import os
from pathlib import Path
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / ".venv"
PYTHON = RUNTIME / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print("python vincula.py setup | mobile --profile DIRECTORY COMMAND | core PROFESSIONAL_ARGS | receiver ARGS")
        return 0
    if argv == ["setup"]:
        if sys.version_info < (3, 11):
            raise SystemExit("Vincula Mobile richiede Python 3.11 o successivo.")
        if not PYTHON.is_file():
            venv.EnvBuilder(with_pip=True).create(RUNTIME)
        wheels = sorted((ROOT / "wheels").glob("*.whl"))
        if len(wheels) != 2:
            raise SystemExit("Il pacchetto deve contenere i due wheel Vincula.")
        return subprocess.call([str(PYTHON), "-m", "pip", "install", "-r",
                                str(ROOT / "agent/requirements.txt"), "-r",
                                str(ROOT / "agent/requirements-professional.txt"), *map(str, wheels)])
    entries = {"mobile": "professional_mobile.py", "core": "professional.py",
               "receiver": "receiver_bootstrap.py"}
    if argv[0] not in entries:
        raise SystemExit("Usa setup, mobile, core o receiver.")
    if not PYTHON.is_file():
        raise SystemExit("Prima esegui python vincula.py setup.")
    return subprocess.call([str(PYTHON), str(ROOT / "agent" / entries[argv[0]]), *argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
