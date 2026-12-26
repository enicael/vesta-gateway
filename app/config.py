from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return default if raw is None or raw == "" else int(raw)


@dataclass(frozen=True)
class Config:
    host: str = "0.0.0.0"
    port: int = 8080
    database_path: str = "/data/vesta-gateway.db"
    owner_username: str = ""
    owner_password_hash: str = ""
    session_secret: str = ""
    session_ttl_seconds: int = 12 * 60 * 60
    cookie_secure: bool = True
    mqtt_enabled: bool = True
    mqtt_host: str = "vesta-mqtt"
    mqtt_port: int = 1883
    mqtt_username: str = "vesta-gateway"
    mqtt_password: str = ""
    mqtt_client_id: str = "vesta-gateway"
    command_ttl_seconds: int = 120
    command_timeout_ms: int = 10_000

    @classmethod
    def from_env(cls) -> "Config":
        cfg = cls(
            host=os.environ.get("HOST", "0.0.0.0"),
            port=_int("PORT", 8080),
            database_path=os.environ.get("DATABASE_PATH", "/data/vesta-gateway.db"),
            owner_username=os.environ.get("VESTA_OWNER_USERNAME", "").strip(),
            owner_password_hash=os.environ.get("VESTA_OWNER_PASSWORD_HASH", "").strip(),
            session_secret=os.environ.get("VESTA_SESSION_SECRET", ""),
            session_ttl_seconds=_int("VESTA_SESSION_TTL_SECONDS", 12 * 60 * 60),
            cookie_secure=_bool("VESTA_COOKIE_SECURE", True),
            mqtt_enabled=_bool("VESTA_MQTT_ENABLED", True),
            mqtt_host=os.environ.get("VESTA_MQTT_HOST", "vesta-mqtt"),
            mqtt_port=_int("VESTA_MQTT_PORT", 1883),
            mqtt_username=os.environ.get("VESTA_MQTT_USERNAME", "vesta-gateway"),
            mqtt_password=os.environ.get("VESTA_MQTT_PASSWORD", ""),
            mqtt_client_id=os.environ.get("VESTA_MQTT_CLIENT_ID", "vesta-gateway"),
            command_ttl_seconds=_int("VESTA_COMMAND_TTL_SECONDS", 120),
            command_timeout_ms=_int("VESTA_COMMAND_TIMEOUT_MS", 10_000),
        )
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if not (1 <= self.port <= 65535):
            raise ValueError("PORT fora da faixa valida")
        if len(self.session_secret) < 32:
            raise ValueError("VESTA_SESSION_SECRET precisa ter pelo menos 32 caracteres")
        if bool(self.owner_username) != bool(self.owner_password_hash):
            raise ValueError(
                "VESTA_OWNER_USERNAME e VESTA_OWNER_PASSWORD_HASH devem ser definidos juntos"
            )
        if self.mqtt_enabled and not self.mqtt_password:
            raise ValueError("VESTA_MQTT_PASSWORD e obrigatoria com MQTT habilitado")
        if not (10 <= self.command_ttl_seconds <= 300):
            raise ValueError("VESTA_COMMAND_TTL_SECONDS deve ficar entre 10 e 300")
        if not (100 <= self.command_timeout_ms <= 60_000):
            raise ValueError("VESTA_COMMAND_TIMEOUT_MS deve ficar entre 100 e 60000")
        if self.session_ttl_seconds < 300:
            raise ValueError("VESTA_SESSION_TTL_SECONDS deve ser pelo menos 300")
