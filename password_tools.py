from __future__ import annotations

import hashlib
import math
import secrets
import string
from pathlib import Path
from dataclasses import dataclass
from typing import List, Optional, Set


@dataclass(frozen=True)
class StrengthResult:
    """Represents a password strength evaluation."""

    score: int  # 0..100
    label: str
    warnings: List[str]


def estimate_entropy_bits(password: str, use_charset_estimate: bool = True) -> float:
    """Estimate entropy in bits using charset heuristic or per-character variety."""
    if not password:
        return 0.0
    if not use_charset_estimate:
        # Very rough: assume ~4 bits/char baseline.
        return float(len(password) * 4)

    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    # If no categories detected, fallback to unique chars count
    if pool == 0:
        pool = max(1, len(set(password)))
    return len(password) * math.log2(pool)


def check_strength(password: str) -> StrengthResult:
    """Check password strength and return score/label/warnings (simple, explainable heuristics)."""
    warnings: List[str] = []
    if not password:
        return StrengthResult(score=0, label="Weak", warnings=["Password is empty."])

    length = len(password)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    classes = sum([has_lower, has_upper, has_digit, has_symbol])
    entropy = estimate_entropy_bits(password)

    score = 0
    score += min(40, length * 2)  # up to 40
    score += classes * 10  # up to 40
    score += min(20, int(entropy / 4))  # up to 20

    # Penalties for common patterns
    lowered = password.lower()
    if "password" in lowered or "admin" in lowered or "qwerty" in lowered:
        score -= 20
        warnings.append("Avoid common words/patterns (e.g., password, qwerty).")
    if length < 12:
        warnings.append("Use at least 12 characters for better security.")
    if classes < 3:
        warnings.append("Mix uppercase, lowercase, numbers, and symbols.")
    if len(set(password)) < max(4, length // 3):
        warnings.append("Avoid repeated characters/patterns.")

    score = max(0, min(100, score))
    # UI mapping requirement:
    # <40 = Weak, 40..70 = Medium, >70 = Strong
    if score > 70:
        label = "Strong"
    elif score >= 40:
        label = "Medium"
    else:
        label = "Weak"
    return StrengthResult(score=score, label=label, warnings=warnings)


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_numbers: bool = True,
    use_symbols: bool = True,
) -> str:
    """Generate a random password with required character groups if enabled."""
    groups: List[str] = []
    if use_lower:
        groups.append(string.ascii_lowercase)
    if use_upper:
        groups.append(string.ascii_uppercase)
    if use_numbers:
        groups.append(string.digits)
    if use_symbols:
        groups.append(string.punctuation)
    if not groups:
        raise ValueError("Select at least one character set.")
    if length < len(groups):
        raise ValueError("Length is too short for the selected character sets.")

    # Ensure at least one from each selected group
    chars = [secrets.choice(g) for g in groups]
    all_chars = "".join(groups)
    chars.extend(secrets.choice(all_chars) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def charset_size(use_upper: bool, use_lower: bool, use_numbers: bool, use_symbols: bool) -> int:
    """Return estimated charset size based on options."""
    n = 0
    if use_lower:
        n += 26
    if use_upper:
        n += 26
    if use_numbers:
        n += 10
    if use_symbols:
        n += len(string.punctuation)
    return n


def entropy_for_generator(length: int, use_upper: bool, use_lower: bool, use_numbers: bool, use_symbols: bool) -> float:
    """Return entropy estimate in bits for generator settings."""
    pool = max(1, charset_size(use_upper, use_lower, use_numbers, use_symbols))
    return float(length) * math.log2(pool)


def entropy_label(bits: float) -> str:
    """Map entropy bits to a human-friendly label."""
    if bits >= 90:
        return "Excellent"
    if bits >= 70:
        return "Very Good"
    if bits >= 50:
        return "Good"
    if bits >= 35:
        return "Fair"
    return "Low"


_COMMON_BREACH_CACHE: Optional[Set[str]] = None
_COMMON_BREACH_MTIME: Optional[float] = None


def _common_passwords_path() -> Path:
    """Return the path to `common_passwords.txt` shipped with the app."""
    return Path(__file__).resolve().parent / "common_passwords.txt"


def _load_common_passwords() -> Set[str]:
    """Load common passwords/hashes from local file into a normalized set."""
    global _COMMON_BREACH_CACHE, _COMMON_BREACH_MTIME

    p = _common_passwords_path()
    try:
        mtime = p.stat().st_mtime
    except Exception:
        return set()

    if _COMMON_BREACH_CACHE is not None and _COMMON_BREACH_MTIME == mtime:
        return _COMMON_BREACH_CACHE

    loaded: Set[str] = set()
    try:
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            loaded.add(s)
    except Exception:
        loaded = set()

    _COMMON_BREACH_CACHE = loaded
    _COMMON_BREACH_MTIME = mtime
    return loaded


def check_offline_breach(password: str) -> bool:
    """
    Purely offline breach check against local `common_passwords.txt`.

    The file may contain either:
    - plaintext passwords (one per line), or
    - SHA1 hashes (40 hex chars) of passwords.

    No network calls are performed.
    """
    if not password:
        return False

    data = _load_common_passwords()
    if not data:
        return False

    # First try plaintext exact match.
    if password in data:
        return True

    # Fallback: if file contains SHA1 hashes, compare against SHA1(password).
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().lower()
    for item in data:
        it = item.strip().lower()
        if len(it) == 40 and all(c in "0123456789abcdef" for c in it) and it == sha1:
            return True

    return False

