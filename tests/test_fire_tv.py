import json
import unittest
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import GatewayError, GatewayService, build_envelope
from app.security import hash_password

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"
FORBIDDEN = (
    "192.0.2.77",
    "aa:bb:cc:dd:ee:ff",
    "REDE-DA-CASA",
    "firetv.local",
    "192.0.2.77:5555",
)


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


def fire_payload(command_id, status="success", reason=None, data=None,
                 command="device.wake"):
    message = {
        "version": 1,
        "command_id": command_id,
        "vesta_id": "vesta-abc123",
        "command": command,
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


class FireTvTests(unittest.TestCase):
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

    def test_wake_and_power_on_envelopes(self):
        wake = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake"
        )
        topic, envelope, qos = self.publisher.messages[-1]
        self.assertEqual(topic, "vesta/vesta-abc123/cmd")
        self.assertEqual(qos, 1)
        self.assertEqual(envelope["command"], "device.wake")
        self.assertEqual(envelope["target"], "fire-tv-stick")
        self.assertEqual(envelope["params"], {"action": "wake"})
        self.assertEqual(envelope["timeout_ms"], 15_000)
        # Validade curta abaixo do teto de 300 s, mesmo com config no teto.
        self.assertLessEqual(envelope["expires_at"] - wake["created_at"], 120)
        self.assertLess(envelope["expires_at"] - wake["created_at"], 300)
        self.assertEqual(wake["action"], "wake")
        self.assertEqual(wake["status"], "sent")

        power = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.power.on",
            "fire-tv-stick", "wake",
        )
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["command"], "device.power.on")
        self.assertEqual(envelope["target"], "fire-tv-stick")
        self.assertEqual(envelope["params"], {"action": "wake"})
        self.assertEqual(power["action"], "wake")

        for key in ("up", "down", "left", "right", "select", "back", "home"):
            command = self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.wake",
                "fire-tv-stick", key,
            )
            _, envelope, _ = self.publisher.messages[-1]
            self.assertEqual(envelope["params"], {"action": key})
            self.assertEqual(command["action"], key)

        # Apelidos da tabela do firmware normalizam para select.
        for alias in ("ok", "confirm"):
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.wake",
                "fire-tv-stick", alias,
            )
            _, envelope, _ = self.publisher.messages[-1]
            self.assertEqual(envelope["params"], {"action": "select"})

        envelope = build_envelope(
            "vesta-abc123", "device.wake", 300, 15_000, now=1_000,
            command_id="cmd-fire-1", action="home",
        )
        self.assertEqual(envelope["expires_at"], 1_120)
        self.assertEqual(envelope["target"], "fire-tv-stick")
        self.assertEqual(envelope["params"], {"action": "home"})

    def test_target_and_action_outside_closed_lists_are_refused(self):
        for target in ("echo-dot", "xbox", "192.0.2.77", "192.0.2.77:5555", ""):
            with self.assertRaises(GatewayError) as raised:
                self.service.create_command(
                    self.owner["id"], "vesta-abc123", "device.wake", target
                )
            self.assertEqual(raised.exception.code, "unknown_target")

        for action in (
            "shell",
            "reboot",
            "input keyevent 26",
            "power_off",
            "text",
            "",
            26,
            {"key": "up"},
        ):
            with self.assertRaises(GatewayError) as raised:
                self.service.create_command(
                    self.owner["id"], "vesta-abc123", "device.wake",
                    "fire-tv-stick", action,
                )
            self.assertEqual(raised.exception.code, "unknown_action")

        # Navegação não vai por device.power.on; ação não entra em
        # comando sem ação. Nada foi publicado nas recusas acima.
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.power.on",
                "fire-tv-stick", "up",
            )
        self.assertEqual(raised.exception.code, "unknown_action")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "system.status", "self", "wake"
            )
        self.assertEqual(raised.exception.code, "unknown_action")
        self.assertEqual(self.publisher.messages, [])

    def test_success_only_with_state_confirmed_and_clean_data(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake"
        )
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                fire_payload(
                    command["command_id"],
                    data={
                        "state_confirmed": True,
                        "wakefulness": "Awake",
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
        self.assertEqual(
            final["response_data"],
            {
                "target": "fire-tv-stick",
                "action": "wake",
                "state_confirmed": True,
            },
        )
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assert_no_house_addressing(json.dumps(final), json.dumps(device))

    def test_authorization_pending_is_honest_unverified(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake"
        )
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                fire_payload(
                    command["command_id"],
                    status="unverified",
                    reason="adb_authorization_required",
                    data={
                        "state_confirmed": False,
                        "authorization_required": True,
                        "ip": "192.0.2.77",
                        "ssid": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "unverified")
        self.assertNotEqual(final["status"], "success")
        self.assertEqual(final["reason"], "adb_authorization_required")
        self.assertTrue(final["response_data"]["authorization_required"])
        self.assertFalse(final["response_data"]["state_confirmed"])
        self.assert_no_house_addressing(json.dumps(final))

    def test_ambiguous_duplicate_never_succeeds(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake",
            "fire-tv-stick", "select",
        )
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                fire_payload(
                    command["command_id"],
                    status="duplicate",
                    reason="duplicate_after_ambiguous_interruption",
                    data={
                        "ambiguous": True,
                        "original_status": "unverified",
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
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake"
        )
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            fire_payload(
                command["command_id"],
                status="failed",
                reason="falha em REDE-DA-CASA 192.0.2.77",
                data={"state_confirmed": False},
            ),
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["reason"], "reason_redacted")
        self.assert_no_house_addressing(json.dumps(final))

    def test_no_response_in_time_becomes_timeout(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake"
        )
        expired = self.service.expire_stale_commands(
            now=command["created_at"] + 31
        )
        self.assertEqual(expired, 1)
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "timeout")
        self.assertEqual(final["reason"], "gateway_no_final_response")

    def test_revoked_unit_cannot_wake(self):
        self.service.revoke_device(self.owner["id"], "vesta-abc123")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.wake"
            )
        self.assertEqual(raised.exception.code, "device_revoked")
        self.assertEqual(self.publisher.messages, [])


class FireTvMigrationTests(unittest.TestCase):
    def test_old_commands_table_gains_action_column(self):
        import os
        import tempfile

        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(path)
        try:
            # Banco da Etapa 3: schema completo, ainda sem a coluna action.
            db = Database(path)
            db._conn.execute("ALTER TABLE commands DROP COLUMN action")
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
            self.assertIn("action", cols)
        finally:
            if os.path.exists(path):
                os.unlink(path)


class FireTvFrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_wake_button_and_remote_keys(self):
        self.assertIn("Acordar Fire Stick", self.js + self.html)
        self.assertIn('data-action="fire-wake"', self.js)
        self.assertIn('command: "device.wake"', self.js)
        self.assertIn('target: "fire-tv-stick"', self.js)
        self.assertIn('action: "wake"', self.js)
        for key in ("up", "down", "left", "right", "select", "back", "home"):
            self.assertIn(f'data-key="{key}"', self.js)
        for label in ("Confirmar", "Voltar", "Home"):
            self.assertIn(label, self.js)
        self.assertIn(".remote", self.css)
        self.assertIn(".fire-state", self.css)

    def test_honest_fire_states(self):
        for label in (
            "Confirmado pela Vesta",
            "Aguardando autorização na TV",
            "aguardando autorização na TV",
            "Sem resposta no prazo",
            "sem resposta no prazo",
            "state_confirmed",
            "adb_authorization_required",
            "nada aqui presume que a TV ligou",
        ):
            self.assertIn(label, self.js)
        # Nada de endereço da casa no frontend do Fire Stick.
        for forbidden in ("last_ip", "mac_address", "adb_address", "5555"):
            self.assertNotIn(forbidden, self.js)


if __name__ == "__main__":
    unittest.main()
