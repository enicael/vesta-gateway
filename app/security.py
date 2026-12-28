from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str, iterations: int = 600_000) -> str:
    if len(password) < 12:
        raise ValueError("a senha do dono precisa ter pelo menos 12 caracteres")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "$".join(
        [
            "pbkdf2_sha256",
            str(iterations),
            _b64encode(salt),
            _b64encode(digest),
        ]
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations_raw, salt_raw, digest_raw = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iterations_raw)
        if iterations < 100_000 or iterations > 2_000_000:
            return False
        expected = _b64decode(digest_raw)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), _b64decode(salt_raw), iterations
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def hash_secret(value: str) -> str:
    """Hash de segredo de alta entropia (credencial do Muse, código de vínculo).

    O valor em si é aleatório e longo, então SHA-256 basta e mantém a
    chamada da API rápida — diferente de senha humana, que usa PBKDF2.
    No servidor fica só este hash: se o banco vazar, ninguém usa o que
    vazou.
    """
    return hashlib.sha256(value.encode()).hexdigest()


def verify_secret(value: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_secret(value), expected_hash)


class SessionSigner:
    def __init__(self, secret: str, ttl_seconds: int):
        self._key = secret.encode()
        self.ttl_seconds = ttl_seconds

    def create(self, user_id: int, username: str, now: int | None = None) -> str:
        issued = int(time.time()) if now is None else now
        payload = {
            "uid": user_id,
            "username": username,
            "iat": issued,
            "exp": issued + self.ttl_seconds,
            "nonce": secrets.token_hex(12),
        }
        body = _b64encode(json.dumps(payload, separators=(",", ":")).encode())
        signature = hmac.new(self._key, body.encode(), hashlib.sha256).digest()
        return f"{body}.{_b64encode(signature)}"

    def verify(self, token: str, now: int | None = None) -> dict | None:
        try:
            body, signature_raw = token.split(".", 1)
            expected = hmac.new(self._key, body.encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(_b64decode(signature_raw), expected):
                return None
            payload = json.loads(_b64decode(body))
            current = int(time.time()) if now is None else now
            if not isinstance(payload, dict) or int(payload["exp"]) <= current:
                return None
            if not isinstance(payload.get("uid"), int):
                return None
            return payload
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            return None

    def csrf_token(self, session_token: str) -> str:
        digest = hmac.new(
            self._key, ("csrf:" + session_token).encode(), hashlib.sha256
        ).digest()
        return _b64encode(digest)

    def verify_csrf(self, session_token: str, supplied: str) -> bool:
        return bool(supplied) and hmac.compare_digest(
            supplied, self.csrf_token(session_token)
        )
