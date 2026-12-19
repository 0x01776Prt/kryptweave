"""Experimental kws1/kwp1 SDK. No automatic key persistence or migration."""
import base64
import binascii
import hashlib
import hmac
import re
import secrets
import threading
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = ["generate_key", "import_key", "export_key", "seal", "open", "hash_data", "hash_password", "verify_password"]
MAX = 16 * 1024 * 1024
_B64 = re.compile(r"[A-Za-z0-9_-]*", re.ASCII)
_KDF_LOCK = threading.Lock()


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode(value: str, maximum: int, exact: int | None = None) -> bytes:
    if not isinstance(value, str) or len(value) > (maximum * 4 + 2) // 3 or not _B64.fullmatch(value):
        raise ValueError("invalid encoding")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) > maximum or (exact is not None and len(raw) != exact) or _encode(raw) != value:
        raise ValueError("invalid encoding")
    return raw


def _text(value: str, maximum: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError("invalid text")
    raw = value.encode("utf-8", errors="strict")
    if len(raw) > maximum:
        raise ValueError("invalid text")
    return raw


def _data(value: str | bytes) -> bytes:
    if not isinstance(value, (str, bytes)) or len(value) > MAX:
        raise ValueError("invalid data")
    raw = value.encode("utf-8", errors="strict") if isinstance(value, str) else value
    if len(raw) > MAX:
        raise ValueError("input too large")
    return raw


def _aad(context: str) -> bytes:
    return b"kryptweave/kws1/aes-256-gcm\x00" + _text(context, 1024)


def _key(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("expected 32-byte key")
    return key


def generate_key() -> bytes:
    return secrets.token_bytes(32)


def import_key(encoded: str) -> bytes:
    return _decode(encoded, 32, 32)


def export_key(key: bytes) -> str:
    """Explicit secret export; never log or expose this value."""
    return _encode(_key(key))


def seal(data: str | bytes, *, key: bytes, context: str) -> str:
    aad, plaintext = _aad(context), _data(data)
    cipher = AESGCM(_key(key))
    nonce = secrets.token_bytes(12)
    body = cipher.encrypt(nonce, plaintext, aad)
    return ".".join(("kws1", _encode(nonce), _encode(body[:-16]), _encode(body[-16:])))


def open(envelope: str, *, key: bytes, context: str) -> bytes:
    try:
        if not isinstance(envelope, str) or len(envelope) > (MAX * 4 + 2) // 3 + 64:
            raise ValueError()
        parts = envelope.split(".", 4)
        if len(parts) != 4 or parts[0] != "kws1":
            raise ValueError()
        nonce = _decode(parts[1], 12, 12)
        ciphertext = _decode(parts[2], MAX)
        tag = _decode(parts[3], 16, 16)
        return AESGCM(_key(key)).decrypt(nonce, ciphertext + tag, _aad(context))
    except (ValueError, TypeError, InvalidTag, binascii.Error):
        raise ValueError("KryptWeave: invalid envelope, key or context") from None


def hash_data(data: str | bytes) -> str:
    return hashlib.sha3_256(_data(data)).hexdigest()


def _derive(password: bytes, salt: bytes) -> bytes:
    if not _KDF_LOCK.acquire(blocking=False):
        raise RuntimeError("password engine busy; retry under application rate limit")
    try:
        return hashlib.scrypt(password, salt=salt, n=131072, r=8, p=1, maxmem=160 * 1024 * 1024, dklen=32)
    finally:
        _KDF_LOCK.release()


def hash_password(password: str) -> str:
    p, salt = _text(password, 1024), secrets.token_bytes(16)
    return "kwp1." + _encode(salt) + "." + _encode(_derive(p, salt))


def verify_password(password: str, record: str) -> bool:
    try:
        if not isinstance(record, str) or len(record) > 80:
            return False
        parts = record.split(".")
        if len(parts) != 3 or parts[0] != "kwp1":
            return False
        salt, expected = _decode(parts[1], 16, 16), _decode(parts[2], 32, 32)
        p = _text(password, 1024)
    except (ValueError, TypeError, binascii.Error):
        return False
    return hmac.compare_digest(_derive(p, salt), expected)
