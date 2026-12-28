from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Iterator


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    device_id TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    binding_status TEXT NOT NULL DEFAULT 'active'
        CHECK (binding_status IN ('active', 'revoked')),
    online INTEGER,
    availability_reason TEXT,
    last_seen_at INTEGER,
    last_status_json TEXT,
    last_status_state TEXT,
    last_status_reason TEXT,
    last_status_at INTEGER,
    reported_devices_json TEXT,
    reported_devices_at INTEGER,
    reported_devices_state TEXT,
    reported_devices_command TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS commands (
    command_id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    device_pk INTEGER NOT NULL REFERENCES devices(id),
    device_id TEXT NOT NULL,
    command TEXT NOT NULL,
    target TEXT NOT NULL,
    action TEXT,
    app TEXT,
    media TEXT,
    status TEXT NOT NULL,
    reason TEXT,
    ambiguous INTEGER NOT NULL DEFAULT 0,
    original_status TEXT,
    envelope_json TEXT NOT NULL,
    response_data_json TEXT,
    timeout_ms INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    final_at INTEGER,
    source TEXT NOT NULL DEFAULT 'portal',
    credential_id TEXT,
    requested_by TEXT,
    idempotency_key TEXT
);

CREATE INDEX IF NOT EXISTS idx_commands_device_created
    ON commands(device_pk, created_at DESC);

CREATE TABLE IF NOT EXISTS command_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    command_id TEXT NOT NULL REFERENCES commands(command_id),
    status TEXT NOT NULL,
    reason TEXT,
    payload_json TEXT NOT NULL,
    received_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_command_events_command
    ON command_events(command_id, id);

-- Frente 2: API autenticada do Muse. O código de vínculo é curto, de
-- uso único e validade de minutos; a credencial é própria da casa e do
-- usuário, com escopo fechado. Dos dois, o servidor guarda só o hash —
-- o valor aparece uma única vez para quem vincula.
CREATE TABLE IF NOT EXISTS muse_link_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    device_pk INTEGER NOT NULL REFERENCES devices(id),
    device_id TEXT NOT NULL,
    label TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    credential_id TEXT
);

CREATE TABLE IF NOT EXISTS muse_credentials (
    public_id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    device_pk INTEGER NOT NULL REFERENCES devices(id),
    device_id TEXT NOT NULL,
    label TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_muse_credentials_owner
    ON muse_credentials(owner_id, created_at DESC);

-- Biblioteca de mídia do dono. A URL cadastrada fica só no servidor e
-- no envelope para a Vesta daquela casa; lista/descoberta/histórico
-- mostram nome, slug, tipo e estado, nunca a URL.
CREATE TABLE IF NOT EXISTS media_library (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    device_pk INTEGER NOT NULL REFERENCES devices(id),
    device_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('video', 'audio', 'youtube')),
    source_url TEXT NOT NULL,
    content_type TEXT,
    youtube_video_id TEXT,
    state TEXT NOT NULL CHECK (state IN ('ready', 'requires_custom_receiver')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(device_pk, slug)
);

CREATE INDEX IF NOT EXISTS idx_media_library_device
    ON media_library(device_pk, title);
"""


class Database:
    """SQLite proprio da stack; nao usa o Postgres de outros projetos."""

    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            directory = os.path.dirname(os.path.abspath(path))
            os.makedirs(directory, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """Colunas novas em banco já existente (a stack roda com volume)."""
        additions = {
            "devices": (
                ("reported_devices_json", "TEXT"),
                ("reported_devices_at", "INTEGER"),
                ("reported_devices_state", "TEXT"),
                ("reported_devices_command", "TEXT"),
            ),
            # Etapa 4: ação tipada (wake, up, select, ...). Etapa 5:
            # aplicativo tipado do device.app.open (prime-video, paramount).
            # Etapa 6: mídia tipada do device.media (demo-video, ...).
            # Frente 2: origem do comando (portal ou API do Muse), quem
            # pediu e chave de idempotência da chamada da API.
            "commands": (
                ("action", "TEXT"),
                ("app", "TEXT"),
                ("media", "TEXT"),
                ("source", "TEXT NOT NULL DEFAULT 'portal'"),
                ("credential_id", "TEXT"),
                ("requested_by", "TEXT"),
                ("idempotency_key", "TEXT"),
            ),
        }
        for table, columns in additions.items():
            existing = {
                row[1] for row in self._conn.execute(f"PRAGMA table_info({table})")
            }
            if not existing:
                continue
            for column, kind in columns:
                if column not in existing:
                    self._conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {kind}"
                    )
        # Idempotência da API: a mesma chave, na mesma credencial, nunca
        # executa duas vezes. Índice parcial, depois das colunas novas.
        self._conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_commands_idempotency
            ON commands(credential_id, idempotency_key)
            WHERE credential_id IS NOT NULL AND idempotency_key IS NOT NULL
            """
        )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def query_one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def query_all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params).fetchall())

    def close(self) -> None:
        with self._lock:
            self._conn.close()
