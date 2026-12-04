import hashlib
import mimetypes
import re
from pathlib import Path

from fastapi import HTTPException, status

SAFE_INLINE_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "text/plain",
    "text/csv",
    "application/json",
}


def sanitize_filename(filename: str | None) -> str:
    if not filename:
        return "document"
    # Drop any directory components from Windows or POSIX paths
    name = filename.replace("\\", "/").split("/")[-1]
    # Remove control characters, quotes, and path-like characters
    name = re.sub(r'[\x00-\x1f\x7f"<>|:*?\\/]+', "_", name).strip(" .")
    if not name:
        return "document"
    return name[:200]


def normalize_content_type(raw_type: str | None, filename: str) -> str:
    candidate = (raw_type or "").split(";")[0].strip().lower()
    if not candidate or candidate == "application/octet-stream":
        guessed, _ = mimetypes.guess_type(filename)
        if guessed:
            candidate = guessed.lower()
    return candidate or "application/octet-stream"


def safe_inline_media_type(stored_type: str) -> str:
    """Prevent stored XSS when previewing active content types like HTML or SVG."""
    base = stored_type.split(";")[0].strip().lower()
    if base in SAFE_INLINE_TYPES:
        return base
    if base in {"text/html", "application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml", "text/javascript", "application/javascript"}:
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def validate_upload_bytes(data: bytes, max_bytes: int) -> str:
    if len(data) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty",
        )
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB",
        )
    return hashlib.sha256(data).hexdigest()


def build_content_disposition(disposition: str, filename: str) -> str:
    safe = sanitize_filename(filename)
    # ASCII fallback + RFC 5987 safe quoting
    ascii_safe = Path(safe).name.encode("ascii", "ignore").decode("ascii") or "document"
    ascii_safe = ascii_safe.replace('"', "_")
    return f'{disposition}; filename="{ascii_safe}"'
