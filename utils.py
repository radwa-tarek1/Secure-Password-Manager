from __future__ import annotations

import base64
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


APP_NAME = "Secure Password Manager"
APP_DIR_NAME = "SecurePasswordManager"
DB_FILENAME = "vault.db"


def utc_now_iso() -> str:
    """Return current UTC time as ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def b64e(data: bytes) -> str:
    """Base64-encode bytes to ASCII string."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Base64-decode ASCII string to bytes."""
    return base64.b64decode(text.encode("ascii"))


def secure_random_bytes(n: int) -> bytes:
    """Generate cryptographically secure random bytes."""
    return secrets.token_bytes(n)


def get_app_data_dir() -> Path:
    """Return OS-specific per-user application data directory."""
    if sys.platform.startswith("win"):
        root = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(root) / APP_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    # Linux / other
    root = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(root) / APP_DIR_NAME


def ensure_app_data_dir() -> Path:
    """Create and return the app data directory."""
    d = get_app_data_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_db_path() -> Path:
    """Return the full path for the SQLite database file."""
    return ensure_app_data_dir() / DB_FILENAME


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes to a file atomically (best-effort)."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def clamp_int(value: int, min_v: int, max_v: int) -> int:
    """Clamp an integer to an inclusive range."""
    return max(min_v, min(max_v, int(value)))


def safe_str(s: Optional[str]) -> str:
    """Normalize None to empty string for UI/DB."""
    return s if s is not None else ""

