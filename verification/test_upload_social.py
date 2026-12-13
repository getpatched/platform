import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

spec = importlib.util.spec_from_file_location("social_upload", Path(__file__).resolve().parents[1] / "scripts/upload-social.py")
social = importlib.util.module_from_spec(spec)
spec.loader.exec_module(social)


class SocialUploadTest(unittest.TestCase):
    def test_stale_record_does_not_block_current_kit(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "count.txt").write_text("2")
            for key in ["a", "b"]:
                (folder / (key * 64 + "-dark.json")).write_text("{}")
            result = MagicMock()
            result.__enter__.return_value.status = 201
            stale = HTTPError("https://getpatched.dev", 409, "stale", {}, None)
            with patch.object(social, "token", return_value="fixture"), patch.object(
                    social.gateway, "open_without_redirect", side_effect=[stale, result]) as send:
                with self.assertRaisesRegex(RuntimeError, "1 stale"):
                    social.upload(folder)
                self.assertEqual(send.call_count, 2)
                self.assertTrue(send.call_args.args[0].full_url.endswith("b" * 64 + "/dark"))
