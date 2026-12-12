from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from prepare_monitor_assets import verified_archive


class PrepareMonitorAssetsTests(unittest.TestCase):
    def test_consumes_the_verified_bytes_even_if_the_input_changes(self):
        original = b"pinned Monitor archive"
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "assets"
            path.write_bytes(original)
            with verified_archive(path, sha256(original).hexdigest()) as staged:
                path.write_bytes(b"replacement data")
                self.assertEqual(staged.read(), original)

    def test_rejects_an_archive_with_a_different_digest(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "assets"
            path.write_bytes(b"unverified Monitor archive")
            archive = verified_archive(path, sha256(b"expected data").hexdigest())
            with ExitStack() as stack, self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                stack.enter_context(archive)
