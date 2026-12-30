# File Encryption and Decryption Tool

A clean, modular Python tool for protecting files using symmetric authenticated encryption (`Fernet` from the Python `cryptography` library). Built as a **BCA Internship Project**.

---

## Project Metadata

| Field | Details |
| :--- | :--- |
| **Project Title** | File Encryption and Decryption Tool |
| **Domain** | Cybersecurity – Cryptography and Data Security |
| **Project Category** | Data Protection |
| **Language** | Python 3 |
| **Library** | `cryptography` (`Fernet`: AES-128-CBC + HMAC-SHA256) |
| **Objective** | Encrypt files so their contents cannot be read normally, decrypt them using the correct key, and verify byte-for-byte restoration using SHA-256 checksums. |

---

## How It Works

1. **Generate a Secret Key:** Creates a cryptographically secure Fernet key and saves it to a `.key` file (e.g., `keys/secret.key`). No keys are hardcoded in source code.
2. **Encrypt a File:** Reads any file (text, PDF, image, binary), calculates its SHA-256 checksum, encrypts it into an unreadable `.enc` file, and saves a `.sha256` sidecar checksum. The original file is left untouched.
3. **Decrypt a File:** Uses the `.key` file to decrypt the `.enc` file into a new file (`decrypted_<original_name>`). If the key is wrong or the file was tampered with, decryption raises `InvalidToken` and writes **no** partial/corrupted output file.
4. **Verify Integrity:** Compares the SHA-256 hash of the original file (or `.sha256` sidecar) against the decrypted file and reports `[PASS]` or `[FAIL]`.

---

## Project Structure

```text
file-encryption-tool/
├── app.py                       # Local web server & JSON API (zero extra frameworks)
├── web/
│   ├── index.html               # Web interface (Key Manager, Encrypt, Decrypt, Verify, Demo)
│   ├── styles.css               # Responsive dark-mode cybersecurity UI theme
│   └── app.js                   # Drag-and-drop uploads, API calls, file downloads
├── main.py                      # Interactive menu-driven CLI & end-to-end demo
├── crypto_utils.py              # Key management, encryption, decryption, SHA-256 hashing
├── sample_files/
│   └── sample_secret.txt        # Ready-to-use sample file for demos
├── tests/
│   ├── test_crypto.py           # Core cryptography unit tests
│   └── test_web_api.py          # Web server & API endpoint tests
├── requirements.txt             # Python dependencies
├── .gitignore                   # Ignores keys, encrypted files, caches, and .venv
└── README.md                    # Documentation and viva Q&A
```

---

## Launch as a Website (Recommended for Demo)

```powershell
# 1. Navigate to the project folder
cd file-encryption-tool

# 2. Start the local web server
python app.py

# 3. Open your browser at:
#    http://127.0.0.1:8000
```

No Flask or FastAPI install is required — `app.py` uses Python's built-in `http.server` and reuses `crypto_utils.py` directly.

---

## Setup & Run CLI (Windows PowerShell)

```powershell
# 1. Navigate to the project folder
cd file-encryption-tool

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the interactive CLI
python main.py

# Or run the automated end-to-end demo directly
python main.py --demo
```

---

## Running Unit Tests

Using Python's built-in `unittest`:
```powershell
python -m unittest discover -s tests -v
```

Or using `pytest` (if installed):
```powershell
pytest -v
```

---

## Sample Output Walkthrough

```text
============================================================
        FILE ENCRYPTION AND DECRYPTION TOOL
  Domain: Cybersecurity - Cryptography and Data Security
  Engine: Python + cryptography (Fernet: AES-128 + HMAC)
============================================================

--- End-to-End Demo ---
  [1/5] Created sample file: demo_output\demo_message.txt
  [2/5] Generated key      : demo_output\demo_secret.key
  [3/5] Encrypted file     : demo_output\demo_message.txt.enc (380 bytes)
        Ciphertext preview : gAAAAABp...
  [4/5] Decrypted file     : demo_output\decrypted_demo_message.txt (211 bytes)
  [5/5] Integrity Verification (SHA-256):
        Original : <64-char hex digest>
        Decrypted: <same 64-char hex digest>

  [PASS] DEMO SUCCESSFUL: Original content restored identically!
```

---

## Security Notes

- **Why `Fernet` is safe:** `Fernet` uses **AES-128 in CBC mode** with PKCS7 padding for confidentiality, a random **128-bit IV** per encryption (so encrypting the same file twice produces different ciphertext), and **HMAC-SHA256** to detect tampering or wrong keys automatically.
- **Key storage best practices:** Never commit `.key` files to Git (`.gitignore` excludes them). Store keys separately from encrypted files and restrict folder permissions.
- **Limitations:** Because `Fernet` is **symmetric**, the exact same key encrypts and decrypts data. Sharing that key safely between two people requires a separate secure channel or an asymmetric wrapper (like RSA/ECDH). Also, `Fernet` loads the full file into memory, so extremely large files (multi-GB) should use streaming encryption in production.

---

## Viva Q&A

**Q1. What is the difference between encryption and hashing?**
- **Encryption** is two-way: plaintext is converted into ciphertext using a key and can be restored with the key (`AES` / `Fernet`).
- **Hashing** is one-way: data is mapped to a fixed-length fingerprint (`SHA-256`). You cannot reverse a hash back into the original file; it is used to verify integrity.

**Q2. What is the difference between symmetric and asymmetric cryptography?**
- **Symmetric cryptography** (e.g., AES, Fernet) uses **one shared secret key** for both encryption and decryption. It is very fast and ideal for encrypting files.
- **Asymmetric cryptography** (e.g., RSA, ECC) uses a **public key** to encrypt and a **private key** to decrypt. It solves key sharing but is slower for large files.

**Q3. How does `Fernet` ensure both confidentiality and integrity?**
- **Confidentiality:** Encrypts data with **AES-128-CBC** so no one without the key can read it.
- **Integrity & Authenticity:** Attaches an **HMAC-SHA256** authentication tag. Before decrypting, `Fernet` verifies the tag. If even 1 bit of the file is modified or the wrong key is used, it raises `InvalidToken`.

**Q4. Why do we also compare SHA-256 checksums after decryption?**
- Comparing the SHA-256 hash of the original and decrypted files gives an independent, verifiable proof that every single byte of the restored file matches the original.

**Q5. What happens if someone tries to decrypt with the wrong key?**
- `Fernet.decrypt()` raises `InvalidToken`. Our tool catches this error cleanly, displays a clear message, and does **not** create a corrupted or partial output file.
