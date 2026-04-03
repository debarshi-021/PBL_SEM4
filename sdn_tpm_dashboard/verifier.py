"""Signature verification helpers for USB payloads."""

from __future__ import annotations

import base64
import subprocess
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
TRUSTED_PUBLIC_KEY = BASE_DIR / "shared" / "trusted_pub.pem"


def _run_openssl_verify(data_file: Path, sig_file: Path) -> bool:
    """Run OpenSSL verify command with provided data/signature files."""
    cmd = [
        "openssl",
        "dgst",
        "-sha256",
        "-verify",
        str(TRUSTED_PUBLIC_KEY),
        "-signature",
        str(sig_file),
        str(data_file),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return result.returncode == 0


def _decode_base64_signature(sig_file: Path) -> Path | None:
    """Decode a base64 signature into a temporary binary file."""
    try:
        raw_text = sig_file.read_text(encoding="utf-8").strip()
        decoded = base64.b64decode(raw_text, validate=True)
    except (UnicodeDecodeError, ValueError):
        return None

    handle = tempfile.NamedTemporaryFile(prefix="sig_", suffix=".bin", delete=False)
    with handle:
        handle.write(decoded)

    return Path(handle.name)


def verify_device_payload(device_path: str | Path) -> bool:
    """Verify `data.txt` and `sig.bin` in a detected device folder.

    Supports either a raw binary signature or a base64-encoded signature file.
    """
    device_root = Path(device_path)
    data_file = device_root / "data.txt"
    sig_file = device_root / "sig.bin"

    if not data_file.exists() or not sig_file.exists() or not TRUSTED_PUBLIC_KEY.exists():
        return False

    # First attempt: signature stored as raw binary bytes.
    if _run_openssl_verify(data_file, sig_file):
        return True

    # Fallback: signature stored as base64 text for source-control friendliness.
    temp_sig = _decode_base64_signature(sig_file)
    if not temp_sig:
        return False

    try:
        return _run_openssl_verify(data_file, temp_sig)
    finally:
        temp_sig.unlink(missing_ok=True)
