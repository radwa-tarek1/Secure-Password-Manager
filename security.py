from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Set

from utils import b64d, b64e


MAX_FAILED_ATTEMPTS = 3
LOCKOUT_SECONDS = 60  # lock for 1 minute after 3 failures


@dataclass
class LockState:
    """Holds lockout state for login attempts."""

    failed_attempts: int
    lock_until_epoch: float


def sha1_hex(text: str) -> str:
    """Return SHA1 hex digest of a string."""
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def load_breached_hashes(path: Path) -> Set[str]:
    """Load breached password SHA1 hashes (one per line) from a file."""
    hashes: Set[str] = set()
    if not path.exists():
        return hashes
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        # Allow either raw SHA1 hashes or plaintext lines
        if len(s) == 40 and all(c in "0123456789abcdefABCDEF" for c in s):
            hashes.add(s.lower())
        else:
            hashes.add(sha1_hex(s).lower())
    return hashes


def is_breached(password_plain: str, breached_hashes: Set[str]) -> bool:
    """Return True if password is found in breached hashes."""
    if not password_plain:
        return False
    return sha1_hex(password_plain).lower() in breached_hashes


def default_lock_state() -> LockState:
    """Return a default (unlocked) lock state."""
    return LockState(failed_attempts=0, lock_until_epoch=0.0)


def is_locked(state: LockState) -> bool:
    """Return True if currently locked out."""
    return time.time() < float(state.lock_until_epoch)


def record_failed_attempt(state: LockState) -> LockState:
    """Record a failed attempt and return updated state (may trigger lockout)."""
    failed = int(state.failed_attempts) + 1
    lock_until = float(state.lock_until_epoch)
    if failed >= MAX_FAILED_ATTEMPTS:
        lock_until = time.time() + LOCKOUT_SECONDS
        failed = 0  # reset counter after triggering lock
    return LockState(failed_attempts=failed, lock_until_epoch=lock_until)


def reset_attempts(state: LockState) -> LockState:
    """Reset failed login attempts."""
    return LockState(failed_attempts=0, lock_until_epoch=0.0)

