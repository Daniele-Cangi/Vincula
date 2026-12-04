import json
import re
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import build_professional_mobile as mobile_package
from build_core_release import build as build_core_release
from build_professional_mobile import artifact_path


class ProfessionalMobileArtifactTests(unittest.TestCase):
    def test_artifact_must_resolve_inside_staging_directory(self):
        with TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            staging = parent / "staging"
            staging.mkdir()
            apk_name = "vincula.apk"
            allowed = staging / apk_name
            allowed.touch()
            (parent / apk_name).touch()
            pattern = re.escape(apk_name)

            self.assertEqual(artifact_path(staging, Path(apk_name), pattern), allowed)
            with self.assertRaisesRegex(ValueError, "Unexpected artifact"):
                artifact_path(staging, Path("..") / apk_name, pattern)

    @unittest.skipUnless(shutil.which("git"), "The release builder requires Git")
    def test_windows_bundle_embeds_the_same_core_manifest_as_the_standalone_release(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            apk = root / "vincula.apk"
            discovery = root / "vincula_discovery-0.13.0-py3-none-any.whl"
            mobile = root / "vincula_mobile_adapter-0.1.0-py3-none-any.whl"
            for path in (apk, discovery, mobile):
                path.write_bytes(b"fixture")
            output, standalone = root / "vincula.zip", root / "standalone"
            args = SimpleNamespace(artifact_root=root, apk=apk, discovery=discovery, mobile=mobile,
                build_tools=root, output=output, mobile_revision="1" * 40)
            with patch.object(mobile_package, "android", return_value=True):
                mobile_package.build(args)
            with ZipFile(output) as package:
                outer = json.loads(package.read("_release-manifest.json"))
                build_core_release(mobile_package.ROOT, outer["core_revision"], standalone)
                embedded = package.read("core/_release-manifest.json")
                self.assertEqual(embedded, (standalone / "_release-manifest.json").read_bytes())
                for name in json.loads(embedded)["files"]:
                    self.assertEqual(package.read("core/" + name), (standalone / name).read_bytes())
                self.assertIn("core/_release-manifest.json", outer["files"])
