"""Upload validation and sanitization services.

Uploaded log files are UNTRUSTED DATA. Defense in depth:
1. Extension allowlist, size limit, content sniffing (reject binary).
2. Files are stored under a server-generated name (the SHA-256), never the
   user-supplied name, removing path traversal / filename injection.
3. Field values are length-capped and control characters stripped during
   normalization (see sanitize_text) — the first line of prompt-injection
   defense for the optional LLM stage.
4. Files are only ever read as text; never executed, imported or evaluated.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from app.config import get_settings

MAX_FIELD_LEN = 256
MAX_RAW_LINE_LEN = 2000
_BINARY_SNIFF_BYTES = 1024


class UploadRejected(Exception):
    """Raised when an uploaded file fails validation."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sanitize_text(value: object, max_len: int = MAX_FIELD_LEN) -> str:
    """Make any log field safe to store, display and forward to an LLM:
    stringify, strip control characters, cap length."""
    if value is None:
        return ""
    text = str(value)
    text = "".join(ch for ch in text if ch == "\t" or ch == "\n" or ord(ch) >= 32)
    text = text.replace("\n", " ").replace("\t", " ").strip()
    if len(text) > max_len:
        text = text[:max_len]
    return text


def sanitize_raw_line(line: str) -> str:
    """Raw evidence lines keep readability but lose control characters and
    are capped harder."""
    return sanitize_text(line, MAX_RAW_LINE_LEN)


def validate_upload(filename: str, data: bytes) -> tuple[str, int, str]:
    """Validate an in-memory upload. Returns (stored_name, size, sha256).

    Raises UploadRejected with a user-safe message on any violation.
    """
    settings = get_settings()
    max_bytes = settings.upload_max_size_mb * 1024 * 1024

    if not filename or not filename.strip():
        raise UploadRejected("Filename is empty.")
    ext = Path(filename).suffix.lower()
    if ext not in settings.allowed_extensions:
        raise UploadRejected(
            f"File extension '{ext or '(none)'}' is not allowed. Allowed:"
            f" {', '.join(settings.allowed_extensions)}"
        )
    if len(data) == 0:
        raise UploadRejected("File is empty.")
    if len(data) > max_bytes:
        raise UploadRejected(
            f"File is {len(data) / 1024 / 1024:.1f} MB;"
            f" maximum is {settings.upload_max_size_mb} MB."
        )
    # Content sniff: reject files containing NUL bytes (binary masquerading as text)
    if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
        raise UploadRejected("File appears to be binary; only text logs are accepted.")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise UploadRejected("File is not valid UTF-8 text.")

    digest = sha256_bytes(data)
    stored_name = f"{digest}{ext}"
    return stored_name, len(data), digest


def store_upload(data: bytes, stored_name: str) -> Path:
    """Write the upload under its content-hash name and return the path."""
    settings = get_settings()
    settings.ensure_dirs()
    path = settings.uploads_dir / stored_name
    path.write_bytes(data)
    return path
