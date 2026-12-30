"""
tests/test_crypto.py
Unit tests for crypto_utils.py.

Covers:
  - Encrypt/decrypt round-trip matches original text bytes
  - Decryption fails gracefully with the wrong key (no output file created)
  - Missing file handling raises FileNotFoundError
  - Binary file handling (arbitrary bytes including null/non-UTF-8 bytes)
  - SHA-256 integrity verification (matching and mismatched files)
  - Overwrite protection raises FileExistsError
"""

import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import InvalidToken

from crypto_utils import (
    decrypt_file,
    encrypt_file,
    generate_key,
    load_key,
    verify_file_integrity,
    verify_hash_against_sidecar,
)


class TestFileEncryptionTool(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.key_path = self.root / "keys" / "test.key"
        generate_key(self.key_path)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_text_file_round_trip(self) -> None:
        original = self.root / "secret.txt"
        content = b"Confidential internship project data.\nLine 2: 12345!"
        original.write_bytes(content)

        enc_info = encrypt_file(original, self.key_path)
        enc_path = enc_info["output_path"]
        self.assertTrue(enc_path.is_file())
        self.assertNotEqual(enc_path.read_bytes(), content)

        dec_info = decrypt_file(enc_path, self.key_path)
        dec_path = dec_info["output_path"]
        self.assertTrue(dec_path.is_file())
        self.assertEqual(dec_path.read_bytes(), content)

        check = verify_file_integrity(original, dec_path)
        self.assertTrue(check["match"])

        sidecar_check = verify_hash_against_sidecar(dec_path, enc_info["hash_path"])
        self.assertTrue(sidecar_check["match"])

    def test_wrong_key_fails_gracefully_without_output(self) -> None:
        original = self.root / "data.txt"
        original.write_text("Top secret message", encoding="utf-8")

        enc_info = encrypt_file(original, self.key_path)
        wrong_key = self.root / "keys" / "wrong.key"
        generate_key(wrong_key)

        expected_output = self.root / "decrypted_data.txt"
        with self.assertRaises(InvalidToken):
            decrypt_file(enc_info["output_path"], wrong_key, output_path=expected_output)

        # Ensure no corrupted/partial output file was left behind
        self.assertFalse(expected_output.exists())

    def test_missing_files_raise_file_not_found(self) -> None:
        missing = self.root / "does_not_exist.txt"

        with self.assertRaises(FileNotFoundError):
            load_key(missing)

        with self.assertRaises(FileNotFoundError):
            encrypt_file(missing, self.key_path)

        with self.assertRaises(FileNotFoundError):
            decrypt_file(missing, self.key_path)

        with self.assertRaises(FileNotFoundError):
            verify_file_integrity(missing, missing)

    def test_binary_file_round_trip(self) -> None:
        binary_file = self.root / "image_like.bin"
        # Arbitrary binary payload including null bytes and non-UTF-8 bytes
        binary_data = bytes(range(256)) * 4
        binary_file.write_bytes(binary_data)

        enc_info = encrypt_file(binary_file, self.key_path)
        dec_info = decrypt_file(enc_info["output_path"], self.key_path)

        self.assertEqual(dec_info["output_path"].read_bytes(), binary_data)
        self.assertTrue(verify_file_integrity(binary_file, dec_info["output_path"])["match"])

    def test_overwrite_protection(self) -> None:
        with self.assertRaises(FileExistsError):
            generate_key(self.key_path, overwrite=False)

        original = self.root / "note.txt"
        original.write_text("Hello world", encoding="utf-8")
        encrypt_file(original, self.key_path)

        with self.assertRaises(FileExistsError):
            encrypt_file(original, self.key_path, overwrite=False)

    def test_integrity_detects_mismatch(self) -> None:
        file_a = self.root / "a.txt"
        file_b = self.root / "b.txt"
        file_a.write_text("Original content", encoding="utf-8")
        file_b.write_text("Tampered content", encoding="utf-8")

        result = verify_file_integrity(file_a, file_b)
        self.assertFalse(result["match"])


if __name__ == "__main__":
    unittest.main()
