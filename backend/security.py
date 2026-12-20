"""Passwords, sessions, encryption at rest, redaction and request limits."""

import base64
import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict, deque

from cryptography.fernet import Fernet, InvalidToken

from .settings import settings

_COST = {"n": 2**14, "r": 8, "p": 1}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}:{hashlib.scrypt(password.encode(), salt=salt, **_COST).hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, _, digest = stored.partition(":")
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **_COST).hex(), digest)


def token_hash(token: str) -> str:
    """Sessions are stored as hashes, so a copied database cannot be used to sign in."""
    return hashlib.sha256(token.encode()).hexdigest()


def _cipher() -> Fernet:
    if settings.encryption_key:
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(settings.encryption_key.encode()).digest()))
    path = settings.data / "encryption.key"
    if not path.exists():
        path.write_bytes(Fernet.generate_key())
        path.chmod(0o600)
    return Fernet(path.read_bytes())


def encrypt(value: str) -> str:
    return _cipher().encrypt(value.encode()).decode()


def decrypt(value: str) -> str | None:
    try:
        return _cipher().decrypt(value.encode()).decode()
    except InvalidToken:
        return None


_PATTERNS = [
    (re.compile(r"\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16})\b"), "[credential]"),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "[email]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), "[private key]"),
    (re.compile(r"\b(bearer|token|password|secret|api[-_]?key)([=:/ ]+)(?!\[)[^\s/&]+", re.I), r"\1\2[redacted]"),
    # Long tokens, but not names written in capitals such as EVOLUTION_RECOMMENDATION_CREATED.
    (re.compile(r"\b(?![A-Z_]+\b)[A-Za-z0-9+_-]{32,}\b"), "[redacted]"),
]


def redact(text: str) -> str:
    """Masks anything in free text that could identify a person or open a session."""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class RateLimit:
    """Allows `limit` calls per `seconds` for each key."""

    def __init__(self, limit: int, seconds: float) -> None:
        self.limit, self.seconds = limit, seconds
        self._seen: defaultdict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        if len(self._seen) > 5000:
            self._seen.clear()
        calls = self._seen[key]
        while calls and now - calls[0] > self.seconds:
            calls.popleft()
        if len(calls) >= self.limit:
            return False
        calls.append(now)
        return True
