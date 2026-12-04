import re
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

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
