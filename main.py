"""
main.py
Interactive menu-driven CLI for the File Encryption and Decryption Tool.

BCA Internship Project
Domain: Cybersecurity - Cryptography and Data Security
Category: Data Protection
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Optional

from cryptography.fernet import InvalidToken

from crypto_utils import (
    DEFAULT_KEY_PATH,
    decrypt_file,
    encrypt_file,
    generate_key,
    verify_file_integrity,
    verify_hash_against_sidecar,
)

PROJECT_BANNER = """
============================================================
        FILE ENCRYPTION AND DECRYPTION TOOL
  Domain: Cybersecurity - Cryptography and Data Security
  Engine: Python + cryptography (Fernet: AES-128 + HMAC)
============================================================
"""

MENU_TEXT = """
Choose an option:
  1. Generate Encryption Key
  2. Encrypt a File
  3. Decrypt a File
  4. Verify File Integrity (SHA-256 comparison)
  5. Run End-to-End Demo (sample -> encrypt -> decrypt -> verify)
  6. Exit
"""


def prompt_path(message: str, default: Optional[str] = None) -> str:
    """Prompt the user for a non-empty file path, with an optional default."""
    suffix = f" [{default}]" if default else ""
    while True:
        raw = input(f"{message}{suffix}: ").strip()
        # Strip accidental surrounding quotes when paths are pasted from Explorer
        cleaned = raw.strip('"').strip("'")
        if cleaned:
            return cleaned
        if default:
            return default
        print("  [!] Path cannot be empty. Please try again.")


def confirm_overwrite(path: Path) -> bool:
    """Ask the user whether to overwrite an existing file."""
    answer = input(
        f"  [?] '{path}' already exists. Overwrite it? (y/N): "
    ).strip().lower()
    return answer in {"y", "yes"}


def handle_generate_key() -> None:
    """Menu Option 1: Generate a new Fernet secret key."""
    print("\n--- Generate Encryption Key ---")
    key_input = prompt_path("Enter path to save key", str(DEFAULT_KEY_PATH))
    key_path = Path(key_input)

    overwrite = False
    if key_path.exists():
        if not confirm_overwrite(key_path):
            print("  [-] Key generation cancelled.")
            return
        overwrite = True

    try:
        saved_path = generate_key(key_path, overwrite=overwrite)
        print(f"  [+] Key generated successfully: {saved_path}")
        print("  [!] Keep this key safe! You need it to decrypt your files.")
    except (FileExistsError, OSError) as exc:
        print(f"  [X] Error: {exc}")


def handle_encrypt_file() -> None:
    """Menu Option 2: Encrypt a selected file."""
    print("\n--- Encrypt a File ---")
    input_path = Path(prompt_path("Enter path of file to encrypt"))
    if not input_path.is_file():
        print(f"  [X] File not found: '{input_path}'.")
        return

    key_path = Path(prompt_path("Enter path to encryption key", str(DEFAULT_KEY_PATH)))
    if not key_path.is_file():
        print(f"  [X] Key file not found: '{key_path}'. Generate one first (Option 1).")
        return

    default_out = input_path.with_name(f"{input_path.name}.enc")
    output_path = Path(prompt_path("Enter output path for encrypted file", str(default_out)))

    overwrite = False
    if output_path.exists():
        if not confirm_overwrite(output_path):
            print("  [-] Encryption cancelled.")
            return
        overwrite = True

    try:
        result = encrypt_file(
            input_path=input_path,
            key_path=key_path,
            output_path=output_path,
            overwrite=overwrite,
            save_hash=True,
        )
        print("\n  [+] File encrypted successfully!")
        print(f"      Original File : {result['input_path']} ({result['original_size']} bytes)")
        print(f"      Encrypted File: {result['output_path']} ({result['encrypted_size']} bytes)")
        print(f"      Original SHA-256: {result['sha256']}")
        if result["hash_path"]:
            print(f"      Checksum Saved: {result['hash_path']}")
    except (FileNotFoundError, FileExistsError, ValueError, OSError) as exc:
        print(f"  [X] Encryption failed: {exc}")


def handle_decrypt_file() -> None:
    """Menu Option 3: Decrypt an encrypted .enc file."""
    print("\n--- Decrypt a File ---")
    encrypted_path = Path(prompt_path("Enter path of encrypted (.enc) file"))
    if not encrypted_path.is_file():
        print(f"  [X] Encrypted file not found: '{encrypted_path}'.")
        return

    key_path = Path(prompt_path("Enter path to encryption key", str(DEFAULT_KEY_PATH)))
    if not key_path.is_file():
        print(f"  [X] Key file not found: '{key_path}'.")
        return

    name = encrypted_path.name[:-4] if encrypted_path.name.endswith(".enc") else encrypted_path.name
    default_out = encrypted_path.with_name(f"decrypted_{name}")
    output_path = Path(prompt_path("Enter output path for decrypted file", str(default_out)))

    overwrite = False
    if output_path.exists():
        if not confirm_overwrite(output_path):
            print("  [-] Decryption cancelled.")
            return
        overwrite = True

    try:
        result = decrypt_file(
            encrypted_path=encrypted_path,
            key_path=key_path,
            output_path=output_path,
            overwrite=overwrite,
        )
        print("\n  [+] File decrypted successfully!")
        print(f"      Encrypted File: {result['encrypted_path']}")
        print(f"      Decrypted File: {result['output_path']} ({result['decrypted_size']} bytes)")
        print(f"      Decrypted SHA-256: {result['sha256']}")

        # Automatically verify if a matching .sha256 sidecar file exists
        sidecar = encrypted_path.with_name(f"{encrypted_path.name}.sha256")
        if sidecar.is_file():
            check = verify_hash_against_sidecar(output_path, sidecar)
            if check["match"]:
                print("  [PASS] Integrity check matched the saved .sha256 checksum!")
            else:
                print("  [FAIL] Integrity check FAILED! Hash does not match sidecar.")
    except InvalidToken as exc:
        print(f"  [X] {exc}")
        print("  [-] No output file was created.")
    except (FileNotFoundError, FileExistsError, ValueError, OSError) as exc:
        print(f"  [X] Decryption failed: {exc}")


def handle_verify_integrity() -> None:
    """Menu Option 4: Compare SHA-256 hashes of two files."""
    print("\n--- Verify File Integrity (SHA-256) ---")
    original_path = Path(prompt_path("Enter path of original file (or .sha256 file)"))
    if not original_path.is_file():
        print(f"  [X] File not found: '{original_path}'.")
        return

    decrypted_path = Path(prompt_path("Enter path of decrypted file"))
    if not decrypted_path.is_file():
        print(f"  [X] File not found: '{decrypted_path}'.")
        return

    try:
        if original_path.suffix.lower() == ".sha256":
            result = verify_hash_against_sidecar(decrypted_path, original_path)
            print(f"\n  Expected SHA-256 : {result['expected_hash']}")
            print(f"  Decrypted SHA-256: {result['actual_hash']}")
        else:
            result = verify_file_integrity(original_path, decrypted_path)
            print(f"\n  Original SHA-256 : {result['original_hash']}")
            print(f"  Decrypted SHA-256: {result['decrypted_hash']}")

        if result["match"]:
            print("  [PASS] Files are identical byte-for-byte!")
        else:
            print("  [FAIL] Checksums DO NOT match. File may be altered or corrupted.")
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"  [X] Verification failed: {exc}")


def run_end_to_end_demo(base_dir: Optional[Path] = None) -> bool:
    """Menu Option 5: Run a complete create -> encrypt -> decrypt -> verify demo."""
    print("\n--- End-to-End Demo ---")
    work_dir = base_dir if base_dir else Path("demo_output")
    work_dir.mkdir(parents=True, exist_ok=True)

    sample_file = work_dir / "demo_message.txt"
    key_file = work_dir / "demo_secret.key"
    encrypted_file = work_dir / "demo_message.txt.enc"
    decrypted_file = work_dir / "decrypted_demo_message.txt"

    sample_text = (
        "CONFIDENTIAL BCA INTERNSHIP DEMO\n"
        "Project: File Encryption and Decryption Tool\n"
        "Domain : Cybersecurity - Cryptography and Data Security\n"
        "Status : This message is protected using Fernet (AES-128-CBC + HMAC-SHA256).\n"
    )
    sample_file.write_text(sample_text, encoding="utf-8")

    print(f"  [1/5] Created sample file: {sample_file}")
    generate_key(key_file, overwrite=True)
    print(f"  [2/5] Generated key      : {key_file}")

    enc_info = encrypt_file(
        sample_file,
        key_file,
        encrypted_file,
        overwrite=True,
        save_hash=True,
    )
    print(f"  [3/5] Encrypted file     : {enc_info['output_path']} ({enc_info['encrypted_size']} bytes)")
    preview = encrypted_file.read_text(encoding="utf-8")[:60]
    print(f"        Ciphertext preview : {preview}...")

    dec_info = decrypt_file(encrypted_file, key_file, decrypted_file, overwrite=True)
    print(f"  [4/5] Decrypted file     : {dec_info['output_path']} ({dec_info['decrypted_size']} bytes)")

    check = verify_file_integrity(sample_file, decrypted_file)
    print("  [5/5] Integrity Verification (SHA-256):")
    print(f"        Original : {check['original_hash']}")
    print(f"        Decrypted: {check['decrypted_hash']}")

    if check["match"]:
        print("\n  [PASS] DEMO SUCCESSFUL: Original content restored identically!")
        return True

    print("\n  [FAIL] DEMO FAILED: Checksums did not match.")
    return False


def main() -> None:
    """Entry point for interactive CLI or direct ``--demo`` execution."""
    parser = argparse.ArgumentParser(
        description="File Encryption and Decryption Tool (Fernet / AES-128 + HMAC)"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the end-to-end demo directly and exit.",
    )
    args = parser.parse_args()

    print(PROJECT_BANNER)

    if args.demo:
        success = run_end_to_end_demo()
        raise SystemExit(0 if success else 1)

    actions = {
        "1": handle_generate_key,
        "2": handle_encrypt_file,
        "3": handle_decrypt_file,
        "4": handle_verify_integrity,
        "5": run_end_to_end_demo,
    }

    while True:
        print(MENU_TEXT)
        choice = input("Enter choice (1-6): ").strip()

        if choice == "6":
            print("\nExiting File Encryption and Decryption Tool. Goodbye!")
            break

        action = actions.get(choice)
        if action:
            action()
        else:
            print("  [!] Invalid choice. Please enter a number between 1 and 6.")


if __name__ == "__main__":
    main()
