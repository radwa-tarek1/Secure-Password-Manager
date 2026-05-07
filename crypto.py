from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from utils import b64d, b64e, secure_random_bytes


PBKDF2_ITERATIONS = 100_000  # faster login; still uses salt + PBKDF2-HMAC-SHA256
SALT_BYTES = 16
NONCE_BYTES = 12  # recommended for AES-GCM


@dataclass(frozen=True)
class KeyMaterial:
    """Holds derived keys for encryption and fingerprinting."""

    enc_key: bytes  # 32 bytes AES-256 key
    fp_key: bytes  # 32 bytes for HMAC fingerprints


def pbkdf2_derive(master_password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> KeyMaterial:
    """Derive encryption and fingerprint keys from the master password using PBKDF2-HMAC-SHA256."""
    if not isinstance(master_password, str) or master_password == "":
        raise ValueError("Master password must be a non-empty string.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise ValueError("Salt must be >= 16 bytes.")

    dk = hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"), salt, int(iterations), dklen=64)
    return KeyMaterial(enc_key=dk[:32], fp_key=dk[32:])


def new_salt() -> bytes:
    """Create a new random salt."""
    return secure_random_bytes(SALT_BYTES)


def encrypt_text(plaintext: str, km: KeyMaterial) -> Tuple[str, str]:
    """Encrypt text using AES-256-GCM; returns (nonce_b64, ciphertext_b64)."""
    nonce = secure_random_bytes(NONCE_BYTES)
    aes = AESGCM(km.enc_key)
    ct = aes.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    return b64e(nonce), b64e(ct)


def decrypt_text(nonce_b64: str, ciphertext_b64: str, km: KeyMaterial) -> str:
    """Decrypt text previously encrypted by encrypt_text."""
    nonce = b64d(nonce_b64)
    ct = b64d(ciphertext_b64)
    aes = AESGCM(km.enc_key)
    pt = aes.decrypt(nonce, ct, associated_data=None)
    return pt.decode("utf-8")


def make_password_fingerprint(password_plain: str, km: KeyMaterial) -> str:
    """Compute a keyed HMAC fingerprint for duplicate detection without storing plaintext."""
    mac = hmac.new(km.fp_key, password_plain.encode("utf-8"), hashlib.sha256).digest()
    return b64e(mac)


def make_master_verifier(km: KeyMaterial) -> str:
    """Return a verifier token used to validate the master password without storing it."""
    # Encrypt a fixed string and store the ciphertext; successful decrypt validates key.
    nonce_b64, ct_b64 = encrypt_text("SPM_VERIFIER_V1", km)
    return f"{nonce_b64}:{ct_b64}"


def verify_master_verifier(verifier: str, km: KeyMaterial) -> bool:
    """Verify a stored master verifier token using derived keys."""
    try:
        nonce_b64, ct_b64 = verifier.split(":", 1)
        txt = decrypt_text(nonce_b64, ct_b64, km)
        return txt == "SPM_VERIFIER_V1"
    except Exception:
        return False

