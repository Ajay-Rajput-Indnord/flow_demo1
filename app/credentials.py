"""Signing credentials: user ID + password, re-entered at each signing. Passwords are scrypt-hashed."""
import hashlib
import hmac
import os

MIN_LENGTH = 12
MAX_FAILURES = 5
LOCKOUT_SECONDS = 900
_N, _R, _P = 2**14, 8, 1


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or os.urandom(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return salt.hex(), h.hex()


def check_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    _, h = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(h, hash_hex)


_DUMMY = hash_password("dummy-password-for-timing")


def burn_time(password: str) -> None:
    """Spend the same work for unknown users so existence is not revealed by timing."""
    check_password(password, *_DUMMY)
