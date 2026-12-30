"""
crypto_utils.py
Core cryptography utilities for the File Encryption and Decryption Tool.

Uses Fernet (symmetric authenticated encryption) from the Python `cryptography`
library, which combines:
  - AES-128-CBC for confidentiality (data cannot be read without the key)
  - HMAC-SHA256 for integrity and authenticity (detects tampering or wrong keys)
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

from cryptography.fernet import Fernet, InvalidToken

# Default location for storing the generated secret key
DEFAULT_KEY_PATH = Path("keys") / "secret.key"

# Read chunk size used when calculating SHA-256 hashes (64 KB)
HASH_CHUNK_SIZE = 65536


def generate_key(
    key_path: str | Path = DEFAULT_KEY_PATH,
    overwrite: bool = False,
) -> Path:
    """Generate a new Fernet secret key and save it to ``key_path``.

    Raises:
        FileExistsError: If ``key_path`` already exists and ``overwrite`` is False.
    """
    destination = Path(key_path)

    if destination.exists() and not overwrite:
        raise FileExistsError(
            f"Key file already exists: '{destination}'. "
            "Use overwrite=True to replace it."
        )

    # Ensure parent folder (e.g., keys/) exists before writing
    destination.parent.mkdir(parents=True, exist_ok=True)

    # Fernet.generate_key() produces a URL-safe base64-encoded 32-byte key
    key = Fernet.generate_key()
    destination.write_bytes(key)
    return destination


def load_key(key_path: str | Path) -> bytes:
    """Load an existing Fernet secret key from disk.

    Raises:
        FileNotFoundError: If ``key_path`` does not exist.
        ValueError: If the key file content is not a valid Fernet key.
    """
    source = Path(key_path)
    if not source.is_file():
        raise FileNotFoundError(f"Key file not found: '{source}'.")

    key = source.read_bytes().strip()

    # Validate that the loaded bytes form a properly formatted Fernet key
    try:
        Fernet(key)
    except Exception as exc:
        raise ValueError(
            f"Invalid Fernet key format in '{source}': {exc}"
        ) from exc

    return key


def compute_sha256(file_path: str | Path) -> str:
    """Calculate the SHA-256 hexadecimal digest of a file."""
    target = Path(file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: '{target}'.")

    sha256 = hashlib.sha256()
    with target.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(HASH_CHUNK_SIZE), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def encrypt_file(
    input_path: str | Path,
    key_path: str | Path,
    output_path: Optional[str | Path] = None,
    overwrite: bool = False,
    save_hash: bool = True,
) -> Dict[str, object]:
    """Encrypt a file using Fernet and write the ciphertext to a ``.enc`` file.

    The original file is never modified or deleted. Optionally writes a
    ``.sha256`` sidecar file containing the original file's SHA-256 checksum
    for later integrity verification.
    """
    source = Path(input_path)
    if not source.is_file():
        raise FileNotFoundError(f"Input file not found: '{source}'.")

    key = load_key(key_path)
    fernet = Fernet(key)

    destination = (
        Path(output_path) if output_path else source.with_name(f"{source.name}.enc")
    )

    if destination.resolve() == source.resolve():
        raise ValueError(
            "Output path cannot be the same as the original input file."
        )

    if destination.exists() and not overwrite:
        raise FileExistsError(
            f"Encrypted output file already exists: '{destination}'."
        )

    # Read original bytes and compute checksum before encrypting
    original_data = source.read_bytes()
    original_hash = compute_sha256(source)

    # Encrypt data in memory (includes AES-128-CBC ciphertext + HMAC tag)
    encrypted_data = fernet.encrypt(original_data)

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(encrypted_data)

    hash_file_path: Optional[Path] = None
    if save_hash:
        hash_file_path = destination.with_name(f"{destination.name}.sha256")
        hash_file_path.write_text(
            f"{original_hash}  {source.name}\n",
            encoding="utf-8",
        )

    return {
        "input_path": source,
        "output_path": destination,
        "hash_path": hash_file_path,
        "original_size": len(original_data),
        "encrypted_size": len(encrypted_data),
        "sha256": original_hash,
    }


def _default_decrypted_path(encrypted_path: Path) -> Path:
    """Build a readable default path for a decrypted output file."""
    name = encrypted_path.name
    if name.endswith(".enc"):
        original_name = name[:-4]
    else:
        original_name = name
    return encrypted_path.with_name(f"decrypted_{original_name}")


def decrypt_file(
    encrypted_path: str | Path,
    key_path: str | Path,
    output_path: Optional[str | Path] = None,
    overwrite: bool = False,
) -> Dict[str, object]:
    """Decrypt a Fernet-encrypted file and restore its original bytes.

    If decryption fails (wrong key or tampered ciphertext), ``InvalidToken`` is
    raised and no output file is written or corrupted.
    """
    source = Path(encrypted_path)
    if not source.is_file():
        raise FileNotFoundError(f"Encrypted file not found: '{source}'.")

    key = load_key(key_path)
    fernet = Fernet(key)

    destination = (
        Path(output_path) if output_path else _default_decrypted_path(source)
    )

    if destination.resolve() == source.resolve():
        raise ValueError(
            "Output path cannot be the same as the encrypted input file."
        )

    if destination.exists() and not overwrite:
        raise FileExistsError(
            f"Decrypted output file already exists: '{destination}'."
        )

    encrypted_data = source.read_bytes()

    # Decrypt entirely in memory BEFORE creating the output file so that a
    # wrong key or corrupted ciphertext never leaves behind a partial file.
    try:
        decrypted_data = fernet.decrypt(encrypted_data)
    except InvalidToken as exc:
        raise InvalidToken(
            "Decryption failed: Invalid key or corrupted/tampered encrypted file."
        ) from exc

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(decrypted_data)

    return {
        "encrypted_path": source,
        "output_path": destination,
        "decrypted_size": len(decrypted_data),
        "sha256": compute_sha256(destination),
    }


def verify_file_integrity(
    original_path: str | Path,
    decrypted_path: str | Path,
) -> Dict[str, object]:
    """Compare SHA-256 checksums of two files to confirm byte-for-byte match."""
    orig = Path(original_path)
    dec = Path(decrypted_path)

    orig_hash = compute_sha256(orig)
    dec_hash = compute_sha256(dec)

    return {
        "original_path": orig,
        "decrypted_path": dec,
        "original_hash": orig_hash,
        "decrypted_hash": dec_hash,
        "match": orig_hash == dec_hash,
    }


def verify_hash_against_sidecar(
    file_path: str | Path,
    hash_file_path: str | Path,
) -> Dict[str, object]:
    """Verify a file's SHA-256 checksum against a saved ``.sha256`` file."""
    target = Path(file_path)
    sidecar = Path(hash_file_path)
    if not sidecar.is_file():
        raise FileNotFoundError(f"Checksum file not found: '{sidecar}'.")

    content = sidecar.read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError(f"Checksum file is empty: '{sidecar}'.")

    expected_hash = content.split()[0].lower()
    actual_hash = compute_sha256(target).lower()

    return {
        "file_path": target,
        "hash_file_path": sidecar,
        "expected_hash": expected_hash,
        "actual_hash": actual_hash,
        "match": expected_hash == actual_hash,
    }
