import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import GatewayError, GatewayService, build_envelope
from app.security import hash_password
from app.server import Application, make_handler

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"
FORBIDDEN = (
    "192.0.2.77",
    "aa:bb:cc:dd:ee:ff",
    "REDE-DA-CASA",
    "firetv.local",
    "192.0.2.77:5555",
    "com.amazon.avod",
)


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


def app_payload(command_id, status="success", reason=None, data=None):
    message = {
        "version": 1,
        "command_id": command_id,
        "vesta_id": "vesta-abc123",
        "command": "device.app.open",
        "target": "fire-tv-stick",
        "status": status,
        "timestamp": 1_030,
        # Campo extra de topo com endereço da casa: não pode persistir.
        "debug_address": "192.0.2.77:5555",
        "network": "REDE-DA-CASA",
    }
    if reason is not None:
        message["reason"] = reason
    if data is not None:
        message["data"] = data
    return json.dumps(message).encode()


class AppOpenTests(unittest.TestCase):
    def setUp(self):
        self.config = Config(
            database_path=":memory:",
            owner_username="dono",
            owner_password_hash=hash_password("senha-de-teste-123", iterations=100_000),
            session_secret="segredo-de-teste-com-mais-de-32-caracteres",
            mqtt_password="nao-usada-no-teste",
            command_ttl_seconds=300,
        )
        self.db = Database(":memory:")
        self.publisher = FakePublisher()
        self.service = GatewayService(self.config, self.db, self.publisher)
        self.owner = self.service.authenticate("dono", "senha-de-teste-123")
        self.service.bind_device(self.owner["id"], "vesta-abc123", "Vesta da sala")

    def tearDown(self):
        self.db.close()

    def assert_no_house_addressing(self, *blobs):
        events = self.db.query_all("SELECT payload_json FROM command_events")
        blob = " ".join(blobs) + " " + " ".join(
            row["payload_json"] for row in events
        )
        for forbidden in FORBIDDEN:
            self.assertNotIn(forbidden, blob)

    def open_app(self, app="prime-video"):
        return self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.app.open",
            "fire-tv-stick", None, app,
        )

    def test_app_open_envelopes(self):
        for app in ("prime-video", "paramount"):
            command = self.open_app(app)
            topic, envelope, qos = self.publisher.messages[-1]
            self.assertEqual(topic, "vesta/vesta-abc123/cmd")
            self.assertEqual(qos, 1)
            self.assertEqual(envelope["command"], "device.app.open")
            self.assertEqual(envelope["target"], "fire-tv-stick")
            # Única chave em params, só o valor canônico da tabela.
            self.assertEqual(envelope["params"], {"app": app})
            self.assertEqual(envelope["timeout_ms"], 15_000)
            # Validade curta abaixo do teto de 300 s, mesmo com config no teto.
            self.assertLessEqual(envelope["expires_at"] - command["created_at"], 120)
            self.assertLess(envelope["expires_at"] - command["created_at"], 300)
            self.assertEqual(command["app"], app)
            self.assertIsNone(command["action"])
            self.assertEqual(command["status"], "sent")

        envelope = build_envelope(
            "vesta-abc123", "device.app.open", 300, 15_000, now=1_000,
            command_id="cmd-app-1", app="paramount",
        )
        self.assertEqual(envelope["expires_at"], 1_120)
        self.assertEqual(envelope["target"], "fire-tv-stick")
        self.assertEqual(envelope["params"], {"app": "paramount"})

    def test_app_and_target_outside_closed_lists_are_refused(self):
        # Echo Dot bloqueado sem tentativa; nenhum alvo vira endereço.
        for target in ("echo-dot", "xbox", "192.0.2.77", "192.0.2.77:5555", ""):
            with self.assertRaises(GatewayError) as raised:
                self.service.create_command(
                    self.owner["id"], "vesta-abc123", "device.app.open",
                    target, None, "prime-video",
                )
            self.assertEqual(raised.exception.code, "unknown_target")

        # Só o valor canônico sai do gateway: apelido, nome livre, pacote
        # arbitrário, ausência e tipo errado são recusados.
        for app in (
            "netflix",
            "prime",
            "prime_video",
            "paramount-plus",
            "com.amazon.avod",
            "",
            None,
            123,
            {"app": "prime-video"},
        ):
            with self.assertRaises(GatewayError) as raised:
                self.open_app(app)
            self.assertEqual(raised.exception.code, "unknown_app")

        # Ação não entra em device.app.open; aplicativo não entra em
        # comando que não abre aplicativo. Nada foi publicado.
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.app.open",
                "fire-tv-stick", "wake", "prime-video",
            )
        self.assertEqual(raised.exception.code, "unknown_action")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.wake",
                "fire-tv-stick", "wake", "prime-video",
            )
        self.assertEqual(raised.exception.code, "unknown_app")
        self.assertEqual(self.publisher.messages, [])

    def test_success_only_with_app_opened_and_state_confirmed(self):
        command = self.open_app("prime-video")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                app_payload(
                    command["command_id"],
                    data={
                        "app_opened": True,
                        "state_confirmed": True,
                        "package": "com.amazon.avod",
                        "ip": "192.0.2.77",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "ssid": "REDE-DA-CASA",
                        "hostname": "firetv.local",
                        "address": "192.0.2.77:5555",
                        "network": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "success")
        self.assertEqual(final["app"], "prime-video")
        self.assertEqual(
            final["response_data"],
            {
                "target": "fire-tv-stick",
                "app": "prime-video",
                "state_confirmed": True,
                "app_opened": True,
            },
        )
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assert_no_house_addressing(json.dumps(final), json.dumps(device))

    def test_unverified_app_open_not_confirmed_is_honest(self):
        command = self.open_app("paramount")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                app_payload(
                    command["command_id"],
                    status="unverified",
                    reason="app_open_not_confirmed",
                    data={
                        "app_opened": False,
                        "state_confirmed": False,
                        "ip": "192.0.2.77",
                        "ssid": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "unverified")
        self.assertNotEqual(final["status"], "success")
        self.assertEqual(final["reason"], "app_open_not_confirmed")
        self.assertEqual(final["app"], "paramount")
        self.assertFalse(final["response_data"]["app_opened"])
        self.assertFalse(final["response_data"]["state_confirmed"])
        self.assert_no_house_addressing(json.dumps(final))

    def test_ambiguous_duplicate_never_succeeds(self):
        command = self.open_app("prime-video")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                app_payload(
                    command["command_id"],
                    status="duplicate",
                    reason="duplicate_after_ambiguous_interruption",
                    data={
                        "ambiguous": True,
                        "original_status": "unverified",
                        "app_opened": True,
                        "state_confirmed": True,
                        "ip": "192.0.2.77",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "duplicate")
        self.assertTrue(final["ambiguous"])
        self.assertTrue(final["needs_real_state_check"])
        self.assertNotEqual(final["status"], "success")
        self.assert_no_house_addressing(json.dumps(final))

    def test_unknown_reason_does_not_persist(self):
        command = self.open_app("paramount")
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            app_payload(
                command["command_id"],
                status="failed",
                reason="falha em REDE-DA-CASA 192.0.2.77",
                data={"app_opened": False, "state_confirmed": False},
            ),
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["reason"], "reason_redacted")
        self.assert_no_house_addressing(json.dumps(final))

    def test_no_response_in_time_becomes_timeout(self):
        command = self.open_app("prime-video")
        expired = self.service.expire_stale_commands(
            now=command["created_at"] + 31
        )
        self.assertEqual(expired, 1)
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "timeout")
        self.assertEqual(final["reason"], "gateway_no_final_response")

    def test_revoked_unit_cannot_open_app(self):
        self.service.revoke_device(self.owner["id"], "vesta-abc123")
        with self.assertRaises(GatewayError) as raised:
            self.open_app("prime-video")
        self.assertEqual(raised.exception.code, "device_revoked")
        self.assertEqual(self.publisher.messages, [])


class AppOpenHttpTests(unittest.TestCase):
    """Corpo fechado da API: campo extra é 422 e nada é publicado."""

    def setUp(self):
        config = Config(
            database_path=":memory:",
            owner_username="dono",
            owner_password_hash=hash_password("senha-de-teste-123", iterations=100_000),
            session_secret="segredo-de-teste-com-mais-de-32-caracteres",
            cookie_secure=False,
            mqtt_enabled=False,
            mqtt_password="",
        )
        self.db = Database(":memory:")
        self.publisher = FakePublisher()
        service = GatewayService(config, self.db, self.publisher)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(Application(config, service))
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

    def test_extra_field_and_free_payload_are_refused(self):
        _, headers, data = self.request(
            "POST", "/api/login",
            {"username": "dono", "password": "senha-de-teste-123"},
        )
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        auth = {"Cookie": cookie, "X-CSRF-Token": data["csrf_token"]}
        self.request(
            "POST", "/api/devices",
            {"device_id": "vesta-abc123", "display_name": "Vesta da sala"},
            auth,
        )

        for body in (
            {"command": "device.app.open", "target": "fire-tv-stick",
             "app": "prime-video", "params": {"app": "netflix"}},
            {"command": "device.app.open", "target": "fire-tv-stick",
             "app": "prime-video", "payload": "shell"},
            {"command": "device.app.open", "target": "fire-tv-stick",
             "app": "netflix"},
            {"command": "device.app.open", "target": "echo-dot",
             "app": "prime-video"},
        ):
            status, _, data = self.request(
                "POST", "/api/devices/vesta-abc123/commands", body, auth
            )
            self.assertEqual(status, 422, body)
            self.assertIn(
                data["error"],
                {"unknown_field", "unknown_app", "unknown_target"},
            )
        self.assertEqual(self.publisher.messages, [])

        status, _, data = self.request(
            "POST", "/api/devices/vesta-abc123/commands",
            {"command": "device.app.open", "target": "fire-tv-stick",
             "app": "paramount"},
            auth,
        )
        self.assertEqual(status, 202)
        self.assertEqual(data["command"]["app"], "paramount")
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["params"], {"app": "paramount"})


class AppOpenMigrationTests(unittest.TestCase):
    def test_old_commands_table_gains_app_column(self):
        import os
        import tempfile

        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(path)
        try:
            # Banco da Etapa 4: schema completo, ainda sem a coluna app.
            db = Database(path)
            db._conn.execute("ALTER TABLE commands DROP COLUMN app")
            db._conn.commit()
            db.close()
            db = Database(path)
            try:
                cols = {
                    row[1]
                    for row in db._conn.execute("PRAGMA table_info(commands)")
                }
            finally:
                db.close()
            self.assertIn("app", cols)
        finally:
            if os.path.exists(path):
                os.unlink(path)


class AppOpenFrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_open_app_buttons(self):
        self.assertIn("Abrir Prime Video", self.js + self.html)
        self.assertIn("Abrir Paramount", self.js + self.html)
        self.assertIn('data-action="fire-app"', self.js)
        self.assertIn('data-app="prime-video"', self.js)
        self.assertIn('data-app="paramount"', self.js)
        self.assertIn('command: "device.app.open"', self.js)
        self.assertIn('target: "fire-tv-stick"', self.js)
        self.assertIn("app: button.dataset.app", self.js)
        self.assertIn(".fire-apps", self.css)

    def test_honest_app_states(self):
        for label in (
            "app_opened",
            "state_confirmed",
            "app_open_not_confirmed",
            "sem confirmação de abertura",
            "Sem confirmação completa de que o",
            "abriu e o estado foi conferido",
            "nada aqui presume que a TV ligou",
        ):
            self.assertIn(label, self.js)
        # Nada de endereço da casa nem pacote livre no frontend.
        for forbidden in ("last_ip", "mac_address", "adb_address", "5555",
                          "package_name"):
            self.assertNotIn(forbidden, self.js)


if __name__ == "__main__":
    unittest.main()
