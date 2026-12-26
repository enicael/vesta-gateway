from __future__ import annotations

import json
import logging
import re
import secrets
import time
from typing import Any, Protocol

from .config import Config
from .db import Database
from .security import verify_password

LOG = logging.getLogger("vesta_gateway.service")

PROTOCOL_VERSION = 1
DEVICE_ID_RE = re.compile(r"^vesta-[0-9a-f]{6}$")
ALLOWED_COMMANDS = {
    "system.status",
    "device.discover",
    "device.presence",
    "device.wake",
    "device.power.on",
    "device.power.off",
    "firmware.update",
}
IMPLEMENTED_COMMANDS = {"system.status"}
RESPONSE_STATES = {
    "received",
    "processing",
    "success",
    "unverified",
    "failed",
    "timeout",
    "rejected",
    "duplicate",
}
FINAL_STATES = {
    "success",
    "unverified",
    "failed",
    "timeout",
    "rejected",
    "duplicate",
}
# O firmware atual inclui wifi.ip em system.status. A regra do produto e que
# enderecamento da casa nao vira mapa no servidor/frontend, entao o gateway
# remove esses campos antes de persistir ou devolver qualquer resposta.
REDACTED_KEYS = {
    "ip",
    "ip_address",
    "ipv4",
    "ipv6",
    "ssid",
    "password",
    "passwd",
    "token",
    "secret",
    "mqtt_uri",
    "uri",
}


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class Publisher(Protocol):
    @property
    def connected(self) -> bool: ...

    def publish(self, topic: str, payload: bytes, qos: int = 1) -> None: ...


def now_epoch() -> int:
    return int(time.time())


def sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): sanitize(item)
            for key, item in value.items()
            if str(key).lower() not in REDACTED_KEYS
        }
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    return value


def build_envelope(
    device_id: str,
    command: str,
    ttl_seconds: int,
    timeout_ms: int,
    now: int | None = None,
    command_id: str | None = None,
) -> dict[str, Any]:
    """Envelope exato aceito por main/vesta_cmd.c do firmware Etapa 2."""
    issued = now_epoch() if now is None else now
    return {
        "version": PROTOCOL_VERSION,
        "command_id": command_id or f"cmd-{secrets.token_hex(12)}",
        "vesta_id": device_id,
        "command": command,
        "target": "self",
        "timeout_ms": timeout_ms,
        "expires_at": issued + ttl_seconds,
        "params": {},
    }


class GatewayService:
    def __init__(self, config: Config, db: Database, publisher: Publisher | None = None):
        self.config = config
        self.db = db
        self.publisher = publisher
        self.bootstrap_owner()

    def set_publisher(self, publisher: Publisher | None) -> None:
        self.publisher = publisher

    @property
    def mqtt_connected(self) -> bool:
        return bool(self.publisher and self.publisher.connected)

    def bootstrap_owner(self) -> None:
        if not self.config.owner_username:
            return
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users(username, password_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    password_hash=excluded.password_hash,
                    updated_at=excluded.updated_at
                """,
                (
                    self.config.owner_username,
                    self.config.owner_password_hash,
                    now,
                    now,
                ),
            )

    def authenticate(self, username: str, password: str) -> dict | None:
        row = self.db.query_one(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        )
        if row is None or not verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "username": row["username"]}

    def bind_device(self, owner_id: int, device_id: str, display_name: str) -> dict:
        device_id = device_id.strip()
        display_name = display_name.strip()
        if not DEVICE_ID_RE.fullmatch(device_id):
            raise GatewayError(
                422,
                "invalid_device_id",
                "device_id deve seguir o formato vesta- seguido de 6 hexadecimais minusculos",
            )
        if not (1 <= len(display_name) <= 80):
            raise GatewayError(422, "invalid_display_name", "nome da unidade invalido")

        now = now_epoch()
        existing = self.db.query_one(
            "SELECT * FROM devices WHERE device_id = ?", (device_id,)
        )
        if existing is not None and existing["owner_id"] != owner_id:
            raise GatewayError(409, "device_bound_to_another_owner", "unidade ja vinculada")

        with self.db.transaction() as conn:
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices(owner_id, device_id, display_name, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (owner_id, device_id, display_name, now, now),
                )
            else:
                # Revincular uma unidade revogada e uma decisao explicita do dono.
                # Isso nao recria credencial no broker; passwd/ACL continuam fora.
                conn.execute(
                    """
                    UPDATE devices
                    SET display_name = ?, binding_status = 'active', revoked_at = NULL,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (display_name, now, existing["id"]),
                )
        return self.get_device(owner_id, device_id)

    def revoke_device(self, owner_id: int, device_id: str) -> dict:
        device = self._device_row(owner_id, device_id)
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE devices
                SET binding_status = 'revoked', revoked_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (now, now, device["id"]),
            )
        return self.get_device(owner_id, device_id)

    def list_devices(self, owner_id: int) -> list[dict]:
        rows = self.db.query_all(
            "SELECT * FROM devices WHERE owner_id = ? ORDER BY created_at, id",
            (owner_id,),
        )
        return [self._device_to_dict(row) for row in rows]

    def get_device(self, owner_id: int, device_id: str) -> dict:
        return self._device_to_dict(self._device_row(owner_id, device_id))

    def _device_row(self, owner_id: int, device_id: str):
        row = self.db.query_one(
            "SELECT * FROM devices WHERE owner_id = ? AND device_id = ?",
            (owner_id, device_id),
        )
        if row is None:
            raise GatewayError(404, "device_not_found", "unidade nao encontrada")
        return row

    def _device_to_dict(self, row) -> dict:
        last_status = None
        if row["last_status_json"]:
            try:
                last_status = json.loads(row["last_status_json"])
            except json.JSONDecodeError:
                last_status = None
        return {
            "device_id": row["device_id"],
            "display_name": row["display_name"],
            "binding_status": row["binding_status"],
            "online": None if row["online"] is None else bool(row["online"]),
            "availability_reason": row["availability_reason"],
            "last_seen_at": row["last_seen_at"],
            "last_status": last_status,
            "last_status_state": row["last_status_state"],
            "last_status_reason": row["last_status_reason"],
            "last_status_at": row["last_status_at"],
            "created_at": row["created_at"],
            "revoked_at": row["revoked_at"],
        }

    def create_command(self, owner_id: int, device_id: str, command: str) -> dict:
        if command not in ALLOWED_COMMANDS:
            raise GatewayError(422, "unknown_command", "comando fora da lista fechada")
        if command not in IMPLEMENTED_COMMANDS:
            raise GatewayError(
                422,
                "command_not_implemented_yet",
                "comando previsto no protocolo, mas ainda nao implementado nesta etapa",
            )

        device = self._device_row(owner_id, device_id)
        if device["binding_status"] != "active":
            raise GatewayError(409, "device_revoked", "unidade revogada no gateway")

        now = now_epoch()
        envelope = build_envelope(
            device_id=device_id,
            command=command,
            ttl_seconds=self.config.command_ttl_seconds,
            timeout_ms=self.config.command_timeout_ms,
            now=now,
        )
        command_id = envelope["command_id"]

        initial_status = "queued"
        initial_reason = None
        if device["online"] == 0:
            initial_status = "failed"
            initial_reason = "device_offline"
        elif not self.mqtt_connected:
            initial_status = "failed"
            initial_reason = "broker_unavailable"

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO commands(
                    command_id, owner_id, device_pk, device_id, command, target,
                    status, reason, envelope_json, timeout_ms, expires_at,
                    created_at, updated_at, final_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    command_id,
                    owner_id,
                    device["id"],
                    device_id,
                    command,
                    envelope["target"],
                    initial_status,
                    initial_reason,
                    json.dumps(envelope, separators=(",", ":")),
                    envelope["timeout_ms"],
                    envelope["expires_at"],
                    now,
                    now,
                    now if initial_status in FINAL_STATES else None,
                ),
            )

        if initial_status in FINAL_STATES:
            return self.get_command(owner_id, command_id)

        topic = f"vesta/{device_id}/cmd"
        try:
            assert self.publisher is not None
            self.publisher.publish(
                topic,
                json.dumps(envelope, separators=(",", ":")).encode(),
                qos=1,
            )
        except Exception as exc:
            # PUBACK ausente e ambiguo: a mensagem pode ter chegado. Nunca
            # repetir automaticamente nem chamar isso de sucesso.
            LOG.warning("falha publicando comando %s: %s", command_id, exc)
            self._update_command(
                command_id,
                status="unverified",
                reason="publish_ack_not_confirmed",
                final=True,
            )
            return self.get_command(owner_id, command_id)

        self._update_command(command_id, status="sent", reason=None, final=False)
        return self.get_command(owner_id, command_id)

    def list_commands(self, owner_id: int, device_id: str, limit: int = 30) -> list[dict]:
        device = self._device_row(owner_id, device_id)
        rows = self.db.query_all(
            """
            SELECT * FROM commands
            WHERE owner_id = ? AND device_pk = ?
            ORDER BY created_at DESC, command_id DESC
            LIMIT ?
            """,
            (owner_id, device["id"], max(1, min(limit, 100))),
        )
        return [self._command_to_dict(row) for row in rows]

    def get_command(self, owner_id: int, command_id: str) -> dict:
        row = self.db.query_one(
            "SELECT * FROM commands WHERE owner_id = ? AND command_id = ?",
            (owner_id, command_id),
        )
        if row is None:
            raise GatewayError(404, "command_not_found", "comando nao encontrado")
        return self._command_to_dict(row)

    def _command_to_dict(self, row) -> dict:
        response_data = None
        if row["response_data_json"]:
            try:
                response_data = json.loads(row["response_data_json"])
            except json.JSONDecodeError:
                response_data = None
        ambiguous = bool(row["ambiguous"])
        return {
            "command_id": row["command_id"],
            "device_id": row["device_id"],
            "command": row["command"],
            "target": row["target"],
            "status": row["status"],
            "reason": row["reason"],
            "ambiguous": ambiguous,
            "original_status": row["original_status"],
            "needs_real_state_check": bool(
                row["status"] == "duplicate" and ambiguous
            ),
            "response_data": response_data,
            "timeout_ms": row["timeout_ms"],
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "final_at": row["final_at"],
        }

    def handle_mqtt_message(self, topic: str, payload: bytes) -> bool:
        parts = topic.split("/")
        if len(parts) != 3 or parts[0] != "vesta" or parts[2] not in {
            "resp",
            "availability",
        }:
            return False
        device_id = parts[1]
        if not DEVICE_ID_RE.fullmatch(device_id):
            return False

        device = self.db.query_one(
            "SELECT * FROM devices WHERE device_id = ? AND binding_status = 'active'",
            (device_id,),
        )
        if device is None:
            # Unidade desconhecida ou revogada: nao armazenar telemetria dela.
            return False

        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            LOG.warning("payload MQTT invalido em %s", topic)
            return False
        if not isinstance(message, dict):
            return False

        if parts[2] == "availability":
            return self._handle_availability(device, message)
        return self._handle_response(device, message)

    def _handle_availability(self, device, message: dict) -> bool:
        online = message.get("online")
        if not isinstance(online, bool):
            return False
        reason = message.get("reason")
        if reason is not None and not isinstance(reason, str):
            reason = None
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE devices
                SET online = ?, availability_reason = ?, last_seen_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (1 if online else 0, reason, now, now, device["id"]),
            )
        return True

    def _handle_response(self, device, message: dict) -> bool:
        if message.get("version") != PROTOCOL_VERSION:
            return False
        if message.get("vesta_id") != device["device_id"]:
            return False
        command_id = message.get("command_id")
        status = message.get("status")
        if not isinstance(command_id, str) or status not in RESPONSE_STATES:
            return False

        command = self.db.query_one(
            "SELECT * FROM commands WHERE command_id = ? AND device_pk = ?",
            (command_id, device["id"]),
        )
        if command is None:
            return False
        if message.get("command") not in (None, command["command"]):
            return False

        reason = message.get("reason")
        if reason is not None and not isinstance(reason, str):
            reason = None
        data = sanitize(message.get("data")) if isinstance(message.get("data"), dict) else None
        ambiguous = bool(data and data.get("ambiguous") is True)
        original_status = None
        if data and isinstance(data.get("original_status"), str):
            original_status = data["original_status"]

        now = now_epoch()
        clean_message = sanitize(message)
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO command_events(command_id, status, reason, payload_json, received_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    command_id,
                    status,
                    reason,
                    json.dumps(clean_message, separators=(",", ":")),
                    now,
                ),
            )

            current_status = command["status"]
            # Nao rebaixar um estado final para received/processing tardio.
            # Uma resposta final tardia pode substituir o timeout observado
            # pelo gateway, porque ela e a confirmacao real da unidade.
            should_update = not (
                current_status in FINAL_STATES and status not in FINAL_STATES
            )
            if should_update:
                conn.execute(
                    """
                    UPDATE commands
                    SET status = ?, reason = ?, ambiguous = ?,
                        original_status = COALESCE(?, original_status),
                        response_data_json = COALESCE(?, response_data_json),
                        updated_at = ?, final_at = ?
                    WHERE command_id = ?
                    """,
                    (
                        status,
                        reason,
                        1 if ambiguous else int(command["ambiguous"]),
                        original_status,
                        json.dumps(data, separators=(",", ":")) if data is not None else None,
                        now,
                        now if status in FINAL_STATES else command["final_at"],
                        command_id,
                    ),
                )

            conn.execute(
                "UPDATE devices SET online = 1, last_seen_at = ?, updated_at = ? WHERE id = ?",
                (now, now, device["id"]),
            )

            if (
                command["command"] == "system.status"
                and status in {"success", "unverified", "timeout"}
                and data is not None
            ):
                conn.execute(
                    """
                    UPDATE devices
                    SET last_status_json = ?, last_status_state = ?,
                        last_status_reason = ?, last_status_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        json.dumps(data, separators=(",", ":")),
                        status,
                        reason,
                        now,
                        now,
                        device["id"],
                    ),
                )
        return True

    def _update_command(
        self, command_id: str, status: str, reason: str | None, final: bool
    ) -> None:
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE commands
                SET status = ?, reason = ?, updated_at = ?, final_at = ?
                WHERE command_id = ?
                """,
                (status, reason, now, now if final else None, command_id),
            )

    def expire_stale_commands(self, now: int | None = None) -> int:
        current = now_epoch() if now is None else now
        rows = self.db.query_all(
            """
            SELECT command_id, created_at, timeout_ms, expires_at
            FROM commands
            WHERE status IN ('queued', 'sent', 'received', 'processing')
            """
        )
        expired = 0
        for row in rows:
            deadline = min(
                row["expires_at"],
                row["created_at"] + (row["timeout_ms"] / 1000) + 15,
            )
            if current > deadline:
                self._update_command(
                    row["command_id"],
                    status="timeout",
                    reason="gateway_no_final_response",
                    final=True,
                )
                expired += 1
        return expired
