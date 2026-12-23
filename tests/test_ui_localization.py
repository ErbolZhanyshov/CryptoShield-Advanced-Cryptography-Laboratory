import unittest

from cryptoshield.crypto import benchmark, classical, modern, stego
from cryptoshield.ui.app import CryptoShieldApp


class TurkishLocalizationAndUITests(unittest.TestCase):
    def test_turkish_error_messages(self):
        with self.assertRaises(ValueError) as ctx:
            modern.aes_encrypt_text("deneme", "")
        self.assertIn("Parola", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            modern.hmac_sha256("mesaj", "")
        self.assertIn("HMAC", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            classical.vigenere("MERHABA", "123")
        self.assertIn("Vigenère", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx:
            benchmark.aes_benchmark(mib=0)
        self.assertIn("MiB", str(ctx.exception))

    def test_all_nine_tabs_navigation_and_resize(self):
        app = CryptoShieldApp()
        try:
            app.update()
            self.assertEqual(len(app.pages), 9)
            expected_keys = [
                "overview",
                "aes",
                "hybrid",
                "keys",
                "hash",
                "classical",
                "analysis",
                "stego",
                "benchmark",
            ]
            self.assertEqual(list(app.pages.keys()), expected_keys)

            for key in expected_keys:
                app.select_tab(key)
                app.update()
                self.assertEqual(app.active_key, key)
                page = app.pages[key]
                self.assertGreater(page.winfo_width(), 200)
                self.assertGreater(page.winfo_height(), 200)

            # Verify resizing down to minimum dimensions keeps layout intact.
            app.geometry("960x660")
            app.update()
            self.assertGreaterEqual(app.winfo_width(), 960)
            self.assertGreaterEqual(app.winfo_height(), 660)
        finally:
            app.destroy()


if __name__ == "__main__":
    unittest.main()
