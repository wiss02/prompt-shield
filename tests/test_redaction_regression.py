import sys
from pathlib import Path as _Path
sys.path.insert(0, str(_Path(__file__).resolve().parent.parent / "src"))

import tempfile
import unittest
from pathlib import Path
from prompt_shield.scanner import redact_secrets, scan_path, scan_text


class RedactionTests(unittest.TestCase):
    def test_pem_body_removed(self):
        body = "demonstration-only-not-a-real-key"
        value = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + body + "\n-----END ENCRYPTED PRIVATE KEY-----"
        output, count = redact_secrets(value)
        self.assertEqual(output, "[REDACTED:PRIVATE_KEY]")
        self.assertEqual(count, 1)
        self.assertFalse(scan_text(value).safe)

    def test_directory_does_not_follow_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            outside = Path(tmp) / "secret.txt"
            outside.write_text("sk-" + "x" * 30)
            try:
                (root / "link.txt").symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            self.assertTrue(scan_path(root).safe)
