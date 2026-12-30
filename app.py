"""
app.py
Local web server for the File Encryption and Decryption Tool.

Uses Python's built-in `http.server` (no extra frameworks needed) and reuses
`crypto_utils.py` so the web UI performs real Fernet encryption/decryption
and SHA-256 verification.

Run:
    python app.py
Then open:
    http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import mimetypes
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.fernet import Fernet, InvalidToken

from crypto_utils import (
    compute_sha256,
    decrypt_file,
    encrypt_file,
    generate_key,
    verify_file_integrity,
    verify_hash_against_sidecar,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

# Limit single JSON upload payload size to 25 MB for local demo safety
MAX_REQUEST_BYTES = 25 * 1024 * 1024


def _safe_filename(name: str, fallback: str) -> str:
    """Strip directory components to prevent path traversal."""
    cleaned = Path(name or "").name.strip()
    return cleaned if cleaned else fallback


def _decode_b64(data: str, field_name: str) -> bytes:
    """Decode base64 data received from the frontend JSON payload."""
    if not isinstance(data, str) or not data.strip():
        raise ValueError(f"Missing required field: '{field_name}'.")
    try:
        return base64.b64decode(data.encode("ascii"), validate=False)
    except Exception as exc:
        raise ValueError(f"Invalid base64 data in '{field_name}': {exc}") from exc


def _extract_key_bytes(payload: Dict[str, Any]) -> bytes:
    """Accept a Fernet key from either plain text (`key_text`) or base64 (`key_b64`)."""
    key_text = (payload.get("key_text") or "").strip()
    if key_text:
        return key_text.encode("utf-8")

    key_b64 = (payload.get("key_b64") or "").strip()
    if key_b64:
        return _decode_b64(key_b64, "key_b64").strip()

    raise ValueError("Please provide or generate an encryption key (.key).")


def _handle_generate_key() -> Tuple[int, Dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        key_path = Path(tmp) / "secret.key"
        generate_key(key_path, overwrite=True)
        key_bytes = key_path.read_bytes()
        key_text = key_bytes.decode("utf-8")

    return HTTPStatus.OK, {
        "ok": True,
        "filename": "secret.key",
        "key_text": key_text,
        "key_b64": base64.b64encode(key_bytes).decode("ascii"),
        "size": len(key_bytes),
    }


def _handle_encrypt(payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    file_name = _safe_filename(payload.get("file_name", ""), "file.bin")
    file_bytes = _decode_b64(payload.get("file_b64", ""), "file_b64")
    key_bytes = _extract_key_bytes(payload)

    # Validate key before writing anything
    try:
        Fernet(key_bytes)
    except Exception as exc:
        raise ValueError(f"Invalid Fernet key format: {exc}") from exc

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        input_path = tmp_dir / file_name
        key_path = tmp_dir / "secret.key"
        enc_path = tmp_dir / f"{file_name}.enc"

        input_path.write_bytes(file_bytes)
        key_path.write_bytes(key_bytes)

        info = encrypt_file(
            input_path=input_path,
            key_path=key_path,
            output_path=enc_path,
            overwrite=True,
            save_hash=True,
        )

        enc_bytes = enc_path.read_bytes()
        sidecar_path = info["hash_path"]
        sidecar_text = sidecar_path.read_text(encoding="utf-8") if sidecar_path else ""
        preview = enc_bytes.decode("utf-8", errors="replace")[:120]

    return HTTPStatus.OK, {
        "ok": True,
        "original_name": file_name,
        "encrypted_name": f"{file_name}.enc",
        "hash_file_name": f"{file_name}.enc.sha256",
        "original_size": info["original_size"],
        "encrypted_size": info["encrypted_size"],
        "sha256": info["sha256"],
        "ciphertext_preview": preview,
        "encrypted_b64": base64.b64encode(enc_bytes).decode("ascii"),
        "hash_file_text": sidecar_text,
    }


def _handle_decrypt(payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    file_name = _safe_filename(payload.get("file_name", ""), "file.enc")
    enc_bytes = _decode_b64(payload.get("file_b64", ""), "file_b64")
    key_bytes = _extract_key_bytes(payload)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        enc_path = tmp_dir / file_name
        key_path = tmp_dir / "secret.key"

        enc_path.write_bytes(enc_bytes)
        key_path.write_bytes(key_bytes)

        info = decrypt_file(
            encrypted_path=enc_path,
            key_path=key_path,
            overwrite=True,
        )

        dec_path = info["output_path"]
        dec_bytes = dec_path.read_bytes()
        preview = None
        try:
            text_preview = dec_bytes.decode("utf-8")
            preview = text_preview[:400]
        except UnicodeDecodeError:
            preview = None

    return HTTPStatus.OK, {
        "ok": True,
        "encrypted_name": file_name,
        "decrypted_name": dec_path.name,
        "decrypted_size": info["decrypted_size"],
        "sha256": info["sha256"],
        "text_preview": preview,
        "decrypted_b64": base64.b64encode(dec_bytes).decode("ascii"),
    }


def _handle_verify(payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    first_name = _safe_filename(payload.get("first_name", ""), "original")
    first_bytes = _decode_b64(payload.get("first_b64", ""), "first_b64")
    second_name = _safe_filename(payload.get("second_name", ""), "decrypted")
    second_bytes = _decode_b64(payload.get("second_b64", ""), "second_b64")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        first_path = tmp_dir / first_name
        second_path = tmp_dir / second_name
        first_path.write_bytes(first_bytes)
        second_path.write_bytes(second_bytes)

        if first_path.suffix.lower() == ".sha256":
            result = verify_hash_against_sidecar(second_path, first_path)
            return HTTPStatus.OK, {
                "ok": True,
                "mode": "sidecar",
                "match": result["match"],
                "expected_name": first_name,
                "actual_name": second_name,
                "expected_hash": result["expected_hash"],
                "actual_hash": result["actual_hash"],
            }

        result = verify_file_integrity(first_path, second_path)
        return HTTPStatus.OK, {
            "ok": True,
            "mode": "files",
            "match": result["match"],
            "expected_name": first_name,
            "actual_name": second_name,
            "expected_hash": result["original_hash"],
            "actual_hash": result["decrypted_hash"],
        }


def _handle_demo() -> Tuple[int, Dict[str, Any]]:
    sample_text = (
        "CONFIDENTIAL BCA INTERNSHIP DEMO\n"
        "Project : File Encryption and Decryption Tool\n"
        "Domain  : Cybersecurity - Cryptography and Data Security\n"
        "Engine  : Python cryptography (Fernet: AES-128-CBC + HMAC-SHA256)\n"
        "Status  : Verified byte-for-byte restoration via SHA-256!\n"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        sample_path = tmp_dir / "demo_message.txt"
        key_path = tmp_dir / "demo_secret.key"
        enc_path = tmp_dir / "demo_message.txt.enc"
        dec_path = tmp_dir / "decrypted_demo_message.txt"

        sample_path.write_text(sample_text, encoding="utf-8")
        generate_key(key_path, overwrite=True)

        enc_info = encrypt_file(
            sample_path,
            key_path,
            enc_path,
            overwrite=True,
            save_hash=True,
        )
        dec_info = decrypt_file(
            enc_path,
            key_path,
            dec_path,
            overwrite=True,
        )
        check = verify_file_integrity(sample_path, dec_path)

        key_text = key_path.read_text(encoding="utf-8")
        ciphertext_preview = enc_path.read_text(encoding="utf-8")[:140]
        restored_text = dec_path.read_text(encoding="utf-8")

    return HTTPStatus.OK, {
        "ok": True,
        "sample_name": "demo_message.txt",
        "original_text": sample_text,
        "original_size": enc_info["original_size"],
        "key_text": key_text,
        "encrypted_name": "demo_message.txt.enc",
        "encrypted_size": enc_info["encrypted_size"],
        "ciphertext_preview": ciphertext_preview,
        "decrypted_name": "decrypted_demo_message.txt",
        "decrypted_size": dec_info["decrypted_size"],
        "restored_text": restored_text,
        "original_hash": check["original_hash"],
        "decrypted_hash": check["decrypted_hash"],
        "match": check["match"],
    }


class EncryptionWebHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI files and JSON crypto APIs."""

    server_version = "FileEncryptionTool/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Clean concise request logs
        print(f"[{self.address_string()}] {format % args}")

    def _send_json(self, status: int, data: Dict[str, Any]) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Dict[str, Any]:
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc

        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request payload is too large (max 25 MB).")

        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError("Request body must be valid JSON.") from exc

        if not isinstance(payload, dict):
            raise ValueError("JSON payload must be an object.")
        return payload

    def do_GET(self) -> None:
        path_only = self.path.split("?", 1)[0]

        if path_only == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "File Encryption and Decryption Tool",
                    "cipher": "Fernet (AES-128-CBC + HMAC-SHA256)",
                },
            )
            return

        if path_only in {"/", "/index.html", "/app.py"}:
            file_path = WEB_DIR / "index.html"
        else:
            rel = path_only.lstrip("/")
            candidate = (WEB_DIR / rel).resolve()
            # Ensure requested file stays inside WEB_DIR
            if WEB_DIR.resolve() not in candidate.parents and candidate != WEB_DIR.resolve():
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden."})
                return
            file_path = candidate

        if not file_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found."})
            return

        mime_type, _ = mimetypes.guess_type(str(file_path))
        content = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header(
            "Content-Type",
            f"{mime_type or 'application/octet-stream'}; charset=utf-8"
            if (mime_type or "").startswith(("text/", "application/javascript"))
            else (mime_type or "application/octet-stream"),
        )
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        path_only = self.path.split("?", 1)[0]

        try:
            if path_only == "/api/generate-key":
                status, data = _handle_generate_key()
            elif path_only == "/api/demo":
                status, data = _handle_demo()
            elif path_only == "/api/encrypt":
                payload = self._read_json()
                status, data = _handle_encrypt(payload)
            elif path_only == "/api/decrypt":
                payload = self._read_json()
                status, data = _handle_decrypt(payload)
            elif path_only == "/api/verify":
                payload = self._read_json()
                status, data = _handle_verify(payload)
            else:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": f"Unknown API endpoint: {path_only}"},
                )
                return

            self._send_json(status, data)
        except InvalidToken as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": str(exc),
                    "code": "INVALID_TOKEN",
                },
            )
        except (ValueError, FileNotFoundError) as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": str(exc)},
            )
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": f"Server error: {exc}"},
            )


# Top-level entrypoint required by Vercel's Python runtime
class handler(EncryptionWebHandler):
    """Vercel serverless HTTP handler."""


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Start the threaded local HTTP server."""
    server = ThreadingHTTPServer((host, port), EncryptionWebHandler)
    print("=" * 60)
    print("  FILE ENCRYPTION AND DECRYPTION TOOL - WEB APP")
    print("  Domain : Cybersecurity - Cryptography and Data Security")
    print(f"  URL    : http://{host}:{port}")
    print("  Stop   : Press Ctrl+C")
    print("=" * 60)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Web interface for the File Encryption and Decryption Tool"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host address to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port number (default: 8000)")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
