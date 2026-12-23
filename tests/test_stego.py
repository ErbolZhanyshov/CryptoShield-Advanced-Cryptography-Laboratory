import tempfile
import unittest
from pathlib import Path
from PIL import Image

from cryptoshield.crypto import stego


class StegoTests(unittest.TestCase):
    def test_rgb_roundtrip_and_unicode(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "cover.png"
            out = Path(tmp) / "stego.png"
            Image.new("RGB", (64, 64), color=(120, 180, 220)).save(src, format="PNG")

            secret = "Hidden CryptoShield message 🔐"
            stego.hide_message(str(src), str(out), secret)
            self.assertEqual(stego.extract_message(str(out)), secret)

    def test_rgba_alpha_channel_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "alpha.png"
            out = Path(tmp) / "alpha_stego.png"
            img = Image.new("RGBA", (64, 64), color=(50, 100, 150, 77))
            img.save(src, format="PNG")

            stego.hide_message(str(src), str(out), "Alpha intact")
            with Image.open(out) as loaded:
                self.assertEqual(loaded.mode, "RGBA")
                self.assertEqual(loaded.getpixel((0, 0))[3], 77)
                self.assertEqual(loaded.getpixel((63, 63))[3], 77)
            self.assertEqual(stego.extract_message(str(out)), "Alpha intact")

    def test_capacity_overflow_and_missing_magic(self):
        with tempfile.TemporaryDirectory() as tmp:
            tiny = Path(tmp) / "tiny.png"
            out = Path(tmp) / "out.png"
            Image.new("RGB", (4, 4), color=(10, 20, 30)).save(tiny, format="PNG")

            with self.assertRaises(ValueError):
                stego.hide_message(str(tiny), str(out), "Too long for 4x4 image")
            with self.assertRaises(ValueError):
                stego.extract_message(str(tiny))


if __name__ == "__main__":
    unittest.main()
