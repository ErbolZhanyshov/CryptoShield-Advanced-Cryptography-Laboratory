import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cryptoshield.crypto import benchmark, classical, modern


class ModernCryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice_priv, cls.alice_pub = modern.generate_rsa_keypair(2048)
        cls.bob_priv, cls.bob_pub = modern.generate_rsa_keypair(2048)

    def test_aes_roundtrip_and_unicode(self):
        msg = "Merhaba CryptoShield 🔐 UTF-8"
        token = modern.aes_encrypt_text(msg, "StrongPassword!123")
        self.assertTrue(token.startswith("CS1:"))
        self.assertEqual(modern.aes_decrypt_text(token, "StrongPassword!123"), msg)

    def test_aes_empty_text(self):
        token = modern.aes_encrypt_text("", "StrongPassword!123")
        self.assertEqual(modern.aes_decrypt_text(token, "StrongPassword!123"), "")

    def test_aes_wrong_password_and_invalid_tokens(self):
        token = modern.aes_encrypt_text("secret", "correct")
        with self.assertRaises(Exception):
            modern.aes_decrypt_text(token, "wrong")
        with self.assertRaises(ValueError):
            modern.aes_decrypt_text("", "correct")
        with self.assertRaises(ValueError):
            modern.aes_encrypt_text("secret", "")
        with self.assertRaises(ValueError):
            modern.aes_decrypt_text("BAD:AAAA", "correct")
        with self.assertRaises(ValueError):
            modern.aes_decrypt_text("CS1:not-valid-base64!", "correct")
        with self.assertRaises(ValueError):
            modern.aes_decrypt_text("CS1:" + base64.b64encode(b"short").decode(), "correct")

    def test_rsa_key_sizes_and_invalid_size(self):
        with self.assertRaises(ValueError):
            modern.generate_rsa_keypair(1024)
        priv3072, pub3072 = modern.generate_rsa_keypair(3072)
        self.assertEqual(priv3072.key_size, 3072)
        self.assertEqual(pub3072.key_size, 3072)

    def test_key_pem_export_import_and_fingerprint(self):
        pub_pem = modern.export_public_key(self.alice_pub)
        loaded_pub = modern.load_public_key(pub_pem)
        self.assertEqual(
            modern.public_key_fingerprint(self.alice_pub),
            modern.public_key_fingerprint(loaded_pub),
        )
        self.assertEqual(len(modern.public_key_fingerprint(loaded_pub).split(":")), 32)

        with self.assertRaises(ValueError):
            modern.export_private_key(self.alice_priv, "")

        priv_pem = modern.export_private_key(self.alice_priv, "KeyPass!99")
        loaded_priv = modern.load_private_key(priv_pem, "KeyPass!99")
        self.assertEqual(
            modern.public_key_fingerprint(loaded_priv.public_key()),
            modern.public_key_fingerprint(self.alice_pub),
        )
        with self.assertRaises(Exception):
            modern.load_private_key(priv_pem, "WrongPass")

        ec_priv = ec.generate_private_key(ec.SECP256R1())
        ec_pub_pem = ec_priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with self.assertRaises(ValueError):
            modern.load_public_key(ec_pub_pem)

    def test_rsa_oaep_and_signature(self):
        ct = modern.rsa_oaep_encrypt(b"session-key", self.alice_pub)
        self.assertEqual(modern.rsa_oaep_decrypt(ct, self.alice_priv), b"session-key")
        sig = modern.sign(b"document", self.alice_priv)
        self.assertTrue(modern.verify_signature(b"document", sig, self.alice_pub))
        self.assertFalse(modern.verify_signature(b"changed", sig, self.alice_pub))
        self.assertFalse(modern.verify_signature(b"document", sig, self.bob_pub))

    def test_hybrid_separate_roles_and_tamper_cases(self):
        # Alice signs with alice_priv and encrypts for Bob using bob_pub.
        package = modern.hybrid_encrypt(b"confidential report", self.bob_pub, self.alice_priv)
        # Bob verifies Alice's signature using alice_pub and decrypts with bob_priv.
        self.assertEqual(
            modern.hybrid_decrypt(package, self.bob_priv, self.alice_pub),
            b"confidential report",
        )
        # Wrong recipient private key fails.
        with self.assertRaises(Exception):
            modern.hybrid_decrypt(package, self.alice_priv, self.alice_pub)
        # Wrong sender public key fails signature verification.
        with self.assertRaises(InvalidSignature):
            modern.hybrid_decrypt(package, self.bob_priv, self.bob_pub)

        # Tamper detection on raw bytes.
        broken = bytearray(package)
        broken[-3] ^= 1
        with self.assertRaises(Exception):
            modern.hybrid_decrypt(bytes(broken), self.bob_priv, self.alice_pub)

        # Malformed headers / lengths / JSON / version / algorithm / base64.
        with self.assertRaises(ValueError):
            modern.hybrid_decrypt(b"BAD!" + package[4:], self.bob_priv, self.alice_pub)
        with self.assertRaises(ValueError):
            modern.hybrid_decrypt(
                modern.MAGIC + (9999).to_bytes(4, "big") + package[9:],
                self.bob_priv,
                self.alice_pub,
            )

        payload = json.loads(package[9:].decode("utf-8"))
        for bad_patch in [
            {"version": 99},
            {"algorithm": "AES-128-ECB"},
        ]:
            mutated = dict(payload)
            mutated.update(bad_patch)
            packed = json.dumps(mutated, sort_keys=True, separators=(",", ":")).encode("utf-8")
            bad_pkg = modern.MAGIC + len(packed).to_bytes(4, "big") + packed
            with self.assertRaises(ValueError):
                modern.hybrid_decrypt(bad_pkg, self.bob_priv, self.alice_pub)

        # Even if signed by the sender, malformed Base64 or wrong nonce length must be rejected.
        for bad_nonce in ["not!base64", base64.b64encode(b"short").decode("ascii")]:
            signed_bad = dict(payload)
            signed_bad.pop("signature")
            signed_bad["nonce"] = bad_nonce
            canon = json.dumps(signed_bad, sort_keys=True, separators=(",", ":")).encode("utf-8")
            signed_bad["signature"] = base64.b64encode(modern.sign(canon, self.alice_priv)).decode("ascii")
            packed = json.dumps(signed_bad, sort_keys=True, separators=(",", ":")).encode("utf-8")
            with self.assertRaises(ValueError):
                modern.hybrid_decrypt(
                    modern.MAGIC + len(packed).to_bytes(4, "big") + packed,
                    self.bob_priv,
                    self.alice_pub,
                )

        missing_field = dict(payload)
        del missing_field["nonce"]
        packed = json.dumps(missing_field, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with self.assertRaises(ValueError):
            modern.hybrid_decrypt(
                modern.MAGIC + len(packed).to_bytes(4, "big") + packed,
                self.bob_priv,
                self.alice_pub,
            )

    def test_hash_and_hmac(self):
        self.assertEqual(
            modern.sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        tag = modern.hmac_sha256("hello", "secret-key")
        self.assertTrue(modern.verify_hmac("hello", "secret-key", tag.upper()))
        self.assertFalse(modern.verify_hmac("hello!", "secret-key", tag))
        self.assertFalse(modern.verify_hmac("hello", "secret-key", "deadbeef"))
        with self.assertRaises(ValueError):
            modern.hmac_sha256("hello", "")

        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "sample.bin"
            fp.write_bytes(b"abc")
            self.assertEqual(modern.file_sha256(str(fp)), modern.sha256_bytes(b"abc"))


class ClassicalAndBenchmarkTests(unittest.TestCase):
    def test_classical_ciphers_and_analysis(self):
        self.assertEqual(classical.caesar("HELLO", 3), "KHOOR")
        self.assertEqual(classical.caesar("KHOOR", -3), "HELLO")
        self.assertEqual(classical.atbash("ABCxyz"), "ZYXcba")
        self.assertEqual(classical.vigenere("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")
        self.assertEqual(classical.vigenere("LXFOPVEFRNHR", "LEMON", True), "ATTACKATDAWN")
        with self.assertRaises(ValueError):
            classical.vigenere("HELLO", "12345")

        candidates = classical.caesar_bruteforce("KHOOR")
        self.assertEqual(len(candidates), 26)
        self.assertIn((3, "HELLO"), candidates)

        freq = classical.frequency("AAB")
        self.assertEqual(freq[0][0], "A")
        self.assertEqual(freq[0][1], 2)
        self.assertEqual(classical.shannon_entropy(""), 0.0)
        self.assertAlmostEqual(classical.shannon_entropy("AB"), 1.0, places=5)

        pw = classical.secure_password(24, True)
        self.assertEqual(len(pw), 24)
        with self.assertRaises(ValueError):
            classical.secure_password(4)

    def test_benchmark(self):
        res = benchmark.aes_benchmark(mib=1, repeats=2)
        self.assertEqual(res["size_mib"], 1)
        self.assertEqual(res["repeats"], 2)
        self.assertGreater(res["throughput_mib_s"], 0.0)
        with self.assertRaises(ValueError):
            benchmark.aes_benchmark(mib=0)


if __name__ == "__main__":
    unittest.main()
