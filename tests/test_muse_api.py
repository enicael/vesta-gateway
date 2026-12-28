import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import GatewayError, GatewayService
from app.security import hash_password, hash_secret
from app.server import Application, make_handler

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


def make_service():
    config = Config(
        database_path=":memory:",
        owner_username="dono",
        owner_password_hash=hash_password("senha-de-teste-123", iterations=100_000),
        session_secret="segredo-de-teste-com-mais-de-32-caracteres",
        cookie_secure=False,
        mqtt_enabled=False,
        mqtt_password="",
        command_ttl_seconds=120,
    )
    db = Database(":memory:")
    publisher = FakePublisher()
    service = GatewayService(config, db, publisher)
    owner = service.authenticate("dono", "senha-de-teste-123")
    service.bind_device(owner["id"], "vesta-abc123", "Vesta da sala")
    return config, db, publisher, service, owner


def link_credential(service, owner, preset="command", **kwargs):
    link = service.create_link_code(
        owner["id"], "vesta-abc123", "Meu Muse", preset, **kwargs
    )
    exchanged = service.exchange_link_code(link["code"])
    credential = service.authenticate_credential(exchanged["credential"])
    return link, exchanged, credential


class MuseApiServiceTests(unittest.TestCase):
    def setUp(self):
        self.config, self.db, self.publisher, self.service, self.owner = (
            make_service()
        )

    def tearDown(self):
        self.db.close()

    def test_link_code_is_single_use_and_only_hash_is_stored(self):
        link = self.service.create_link_code(
            self.owner["id"], "vesta-abc123", "Meu Muse", "command"
        )
        self.assertRegex(link["code"], r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")
        row = self.db.query_one("SELECT * FROM muse_link_codes")
        self.assertNotIn(link["code"].replace("-", ""), row["code_hash"])
        self.assertEqual(
            row["code_hash"], hash_secret(link["code"].replace("-", ""))
        )

        exchanged = self.service.exchange_link_code(link["code"].lower())
        self.assertTrue(exchanged["credential"].startswith("vesta_cred_"))
        stored = self.db.query_one("SELECT * FROM muse_credentials")
        secret = exchanged["credential"].split(".", 1)[1]
        self.assertNotIn(secret, stored["secret_hash"])
        self.assertEqual(stored["secret_hash"], hash_secret(secret))

        with self.assertRaises(GatewayError) as raised:
            self.service.exchange_link_code(link["code"])
        self.assertEqual(raised.exception.code, "invalid_link_code")
        with self.assertRaises(GatewayError):
            self.service.exchange_link_code("XXXX-XXXX")

    def test_expired_link_code_is_refused(self):
        link = self.service.create_link_code(
            self.owner["id"], "vesta-abc123", "Meu Muse", "command"
        )
        with self.db.transaction() as conn:
            conn.execute("UPDATE muse_link_codes SET expires_at = 1")
        with self.assertRaises(GatewayError) as raised:
            self.service.exchange_link_code(link["code"])
        self.assertEqual(raised.exception.code, "invalid_link_code")

    def test_invalid_and_revoked_credentials_do_not_command(self):
        _, exchanged, credential = link_credential(self.service, self.owner)
        with self.assertRaises(GatewayError) as raised:
            self.service.authenticate_credential("vesta_cred_000000000000.errado")
        self.assertEqual(raised.exception.code, "invalid_credential")
        with self.assertRaises(GatewayError):
            self.service.authenticate_credential("lixo")

        self.service.revoke_credential(
            self.owner["id"], exchanged["credential_id"]
        )
        with self.assertRaises(GatewayError) as raised:
            self.service.authenticate_credential(exchanged["credential"])
        self.assertEqual(raised.exception.code, "credential_revoked")
        self.assertEqual(self.publisher.messages, [])
        listed = self.service.list_credentials(self.owner["id"])["credentials"]
        self.assertIsNotNone(listed[0]["revoked_at"])
        self.assertNotIn("secret", json.dumps(listed))

    def test_api_command_publishes_closed_envelope_and_history_names_requester(self):
        _, _, credential = link_credential(self.service, self.owner)
        command = self.service.api_create_command(
            credential,
            "vesta-abc123",
            "device.wake",
            "fire-tv-stick",
            "home",
            idempotency_key="pedido-home-0001",
        )
        self.assertEqual(command["status"], "sent")
        self.assertEqual(command["outcome"], "pending")
        self.assertEqual(command["source"], "api")
        self.assertEqual(command["requested_by"], "Meu Muse")
        topic, envelope, qos = self.publisher.messages[0]
        self.assertEqual(topic, "vesta/vesta-abc123/cmd")
        self.assertEqual(qos, 1)
        self.assertEqual(envelope["params"], {"action": "home"})
        self.assertLessEqual(envelope["expires_at"] - command["created_at"], 120)

        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            json.dumps(
                {
                    "version": 1,
                    "command_id": command["command_id"],
                    "vesta_id": "vesta-abc123",
                    "command": "device.wake",
                    "target": "fire-tv-stick",
                    "status": "success",
                    "data": {"state_confirmed": True, "ip": "192.0.2.10"},
                }
            ).encode(),
        )
        final = self.service.api_get_command(credential, command["command_id"])
        self.assertEqual(final["outcome"], "confirmed")
        self.assertNotIn("192.0.2.10", json.dumps(final))
        history = self.service.list_commands(self.owner["id"], "vesta-abc123")
        self.assertEqual(history[0]["requested_by"], "Meu Muse")

    def test_idempotency_key_never_executes_twice(self):
        _, _, credential = link_credential(self.service, self.owner)
        first = self.service.api_create_command(
            credential,
            "vesta-abc123",
            "device.media",
            "sala-de-estar",
            "play",
            media="demo-audio",
            idempotency_key="tocar-som-0001",
        )
        again = self.service.api_create_command(
            credential,
            "vesta-abc123",
            "device.media",
            "sala-de-estar",
            "play",
            media="demo-audio",
            idempotency_key="tocar-som-0001",
        )
        self.assertEqual(first["command_id"], again["command_id"])
        self.assertEqual(len(self.publisher.messages), 1)
        with self.assertRaises(GatewayError) as raised:
            self.service.api_create_command(
                credential,
                "vesta-abc123",
                "device.media",
                "sala-de-estar",
                "stop",
                idempotency_key="tocar-som-0001",
            )
        self.assertEqual(raised.exception.code, "idempotency_conflict")
        self.assertEqual(len(self.publisher.messages), 1)

    def test_scope_refusals_publish_nothing(self):
        _, _, read_credential = link_credential(
            self.service, self.owner, preset="read"
        )
        with self.assertRaises(GatewayError) as raised:
            self.service.api_create_command(
                read_credential, "vesta-abc123", "device.wake", "fire-tv-stick", "wake"
            )
        self.assertEqual(raised.exception.code, "out_of_scope")

        _, _, target_credential = link_credential(
            self.service,
            self.owner,
            preset=None,
            commands=["device.wake"],
            targets=["fire-tv-stick"],
        )
        with self.assertRaises(GatewayError) as raised:
            self.service.api_create_command(
                target_credential, "vesta-abc123", "device.wake", "xbox-series-s", "wake"
            )
        self.assertEqual(raised.exception.code, "out_of_scope")
        with self.assertRaises(GatewayError) as raised:
            self.service.api_create_command(
                target_credential, "vesta-def456", "device.wake", "fire-tv-stick", "wake"
            )
        self.assertEqual(raised.exception.code, "out_of_scope")
        self.assertEqual(self.publisher.messages, [])

    def test_closed_lists_still_refuse_through_api(self):
        _, _, credential = link_credential(self.service, self.owner)
        cases = [
            (("net.proxy.tcp",), {}, "unknown_command"),
            (("device.power.off",), {}, "command_not_implemented_yet"),
            (("device.wake", "echo-dot", "wake"), {}, "unknown_target"),
            (("device.wake", "fire-tv-stick", "shell"), {}, "unknown_action"),
            (("device.app.open", "fire-tv-stick"), {"app": "netflix"}, "unknown_app"),
            (
                ("device.media", "sala-de-estar", "play"),
                {"media": "https://exemplo.invalid/x.mp3"},
                "unknown_media",
            ),
            (("system.status",), {"idempotency_key": "curta"}, "invalid_idempotency_key"),
        ]
        for args, kwargs, code in cases:
            with self.assertRaises(GatewayError) as raised:
                self.service.api_create_command(
                    credential, "vesta-abc123", *args, **kwargs
                )
            self.assertEqual(raised.exception.code, code, args)
        self.assertEqual(self.publisher.messages, [])

    def test_ambiguous_duplicate_stays_unverified_through_api(self):
        _, _, credential = link_credential(self.service, self.owner)
        command = self.service.api_create_command(
            credential, "vesta-abc123", "system.status"
        )
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            json.dumps(
                {
                    "version": 1,
                    "command_id": command["command_id"],
                    "vesta_id": "vesta-abc123",
                    "command": "system.status",
                    "target": "self",
                    "status": "duplicate",
                    "reason": "duplicate_after_ambiguous_interruption",
                    "data": {"ambiguous": True, "original_status": "unverified"},
                }
            ).encode(),
        )
        final = self.service.wait_command(credential, command["command_id"], 0)
        self.assertEqual(final["outcome"], "unverified")
        self.assertTrue(final["needs_real_state_check"])

    def test_old_database_migrates_without_losing_history(self):
        import os
        import sqlite3
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "old.db")
            conn = sqlite3.connect(path)
            conn.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id INTEGER NOT NULL,
                    device_id TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    binding_status TEXT NOT NULL DEFAULT 'active',
                    online INTEGER, availability_reason TEXT,
                    last_seen_at INTEGER, last_status_json TEXT,
                    last_status_state TEXT, last_status_reason TEXT,
                    last_status_at INTEGER,
                    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                    revoked_at INTEGER
                );
                CREATE TABLE commands (
                    command_id TEXT PRIMARY KEY,
                    owner_id INTEGER NOT NULL,
                    device_pk INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    command TEXT NOT NULL,
                    target TEXT NOT NULL,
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
                    final_at INTEGER
                );
                INSERT INTO commands VALUES (
                    'cmd-antigo', 1, 1, 'vesta-abc123', 'system.status',
                    'self', 'success', NULL, 0, NULL, '{}', NULL,
                    10000, 2000000000, 1900000000, 1900000000, 1900000000
                );
                """
            )
            conn.commit()
            conn.close()
            migrated = Database(path)
            try:
                columns = {
                    row[1]
                    for row in migrated.query_all("PRAGMA table_info(commands)")
                }
                self.assertTrue(
                    {"source", "credential_id", "requested_by", "idempotency_key"}
                    <= columns
                )
                row = migrated.query_one(
                    "SELECT source FROM commands WHERE command_id = 'cmd-antigo'"
                )
                self.assertEqual(row["source"], "portal")
                self.assertIsNotNone(
                    migrated.query_one(
                        "SELECT name FROM sqlite_master WHERE name = 'muse_credentials'"
                    )
                )
            finally:
                migrated.close()

    def test_scope_validation_rejects_open_commands(self):
        with self.assertRaises(GatewayError) as raised:
            self.service.create_link_code(
                self.owner["id"],
                "vesta-abc123",
                "Meu Muse",
                None,
                commands=["net.proxy.tcp"],
            )
        self.assertEqual(raised.exception.code, "invalid_scope")
        with self.assertRaises(GatewayError):
            self.service.create_link_code(
                self.owner["id"], "vesta-abc123", "Meu Muse", "tudo"
            )


class MuseApiHttpTests(unittest.TestCase):
    def setUp(self):
        self.config, self.db, self.publisher, self.service, self.owner = (
            make_service()
        )
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(Application(self.config, self.service))
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.db.close()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = json.dumps(body) if body is not None else None
        all_headers = dict(headers or {})
        if payload is not None:
            all_headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=all_headers)
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        return response.status, dict(response.getheaders()), json.loads(raw or b"{}")

    def login(self):
        status, headers, data = self.request(
            "POST",
            "/api/login",
            {"username": "dono", "password": "senha-de-teste-123"},
        )
        self.assertEqual(status, 200)
        return headers["Set-Cookie"].split(";", 1)[0], data["csrf_token"]

    def test_full_link_flow_over_http(self):
        cookie, csrf = self.login()
        status, _, data = self.request(
            "POST",
            "/api/muse/link-codes",
            {
                "device_id": "vesta-abc123",
                "label": "Meu Muse",
                "preset": "command",
            },
            {"Cookie": cookie, "X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 201)
        code = data["link_code"]["code"]

        status, _, data = self.request("POST", "/v1/link", {"code": code})
        self.assertEqual(status, 201)
        token = data["credential"]
        auth = {"Authorization": f"Bearer {token}"}

        # Código de uso único: a segunda troca é recusada.
        status, _, data = self.request("POST", "/v1/link", {"code": code})
        self.assertEqual(status, 401)
        self.assertEqual(data["error"], "invalid_link_code")

        status, _, data = self.request("GET", "/v1/me", headers=auth)
        self.assertEqual(status, 200)
        self.assertEqual(data["home"], "vesta-abc123")
        status, _, data = self.request(
            "GET", "/v1/homes/vesta-abc123/devices", headers=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["reported_devices"], [])

        status, _, data = self.request(
            "POST",
            "/v1/homes/vesta-abc123/commands",
            {
                "command": "device.wake",
                "target": "fire-tv-stick",
                "action": "home",
                "idempotency_key": "pedido-home-http",
            },
            auth,
        )
        self.assertEqual(status, 202)
        command_id = data["command"]["command_id"]
        self.assertEqual(data["command"]["outcome"], "pending")

        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            json.dumps(
                {
                    "version": 1,
                    "command_id": command_id,
                    "vesta_id": "vesta-abc123",
                    "command": "device.wake",
                    "target": "fire-tv-stick",
                    "status": "success",
                    "data": {"state_confirmed": True},
                }
            ).encode(),
        )
        status, _, data = self.request(
            "GET", f"/v1/commands/{command_id}?wait=5", headers=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["command"]["outcome"], "confirmed")

        # Portal lista a credencial com escopo e último uso, sem o segredo,
        # e revoga num clique; depois disso a API recusa.
        status, _, data = self.request(
            "GET", "/api/muse/credentials", headers={"Cookie": cookie}
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(data["credentials"]), 1)
        self.assertIsNotNone(data["credentials"][0]["last_used_at"])
        self.assertNotIn(token.split(".", 1)[1], json.dumps(data))
        credential_id = data["credentials"][0]["credential_id"]

        status, _, _ = self.request(
            "POST",
            f"/api/muse/credentials/{credential_id}/revoke",
            {},
            {"Cookie": cookie, "X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200)
        status, _, data = self.request("GET", "/v1/me", headers=auth)
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "credential_revoked")

    def test_api_refusals_over_http_publish_nothing(self):
        _, exchanged, _ = link_credential(self.service, self.owner)
        auth = {"Authorization": f"Bearer {exchanged['credential']}"}
        status, _, _ = self.request("GET", "/v1/me")
        self.assertEqual(status, 401)
        status, _, data = self.request(
            "POST",
            "/v1/homes/vesta-abc123/commands",
            {"command": "device.wake", "target": "fire-tv-stick", "action": "home",
             "url": "https://exemplo.invalid"},
            auth,
        )
        self.assertEqual(status, 422)
        self.assertEqual(data["error"], "unknown_field")
        status, _, data = self.request(
            "POST",
            "/v1/homes/vesta-def456/commands",
            {"command": "system.status"},
            auth,
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "out_of_scope")
        status, _, data = self.request(
            "GET", "/v1/commands/cmd-inexistente?wait=99", headers=auth
        )
        self.assertEqual(status, 422)
        self.assertEqual(data["error"], "invalid_wait")
        self.assertEqual(self.publisher.messages, [])

    def test_portal_shows_link_section_and_requester(self):
        index = (STATIC / "index.html").read_text(encoding="utf-8")
        app_js = (STATIC / "app.js").read_text(encoding="utf-8")
        self.assertIn("Vincular meu Muse", index)
        self.assertIn("Gerar código de vínculo", index)
        self.assertIn("Credenciais vinculadas", index)
        self.assertIn("/api/muse/link-codes", app_js)
        self.assertIn("data-revoke-credential", app_js)
        self.assertIn("pedido pela API", app_js)
        self.assertIn("último uso", app_js)


if __name__ == "__main__":
    unittest.main()
