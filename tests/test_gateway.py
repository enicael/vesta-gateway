import json
import unittest

from app.config import Config
from app.db import Database
from app.gateway import GatewayError, GatewayService, build_envelope
from app.security import hash_password


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.config = Config(
            database_path=":memory:",
            owner_username="dono",
            owner_password_hash=hash_password("senha-de-teste-123", iterations=100_000),
            session_secret="segredo-de-teste-com-mais-de-32-caracteres",
            mqtt_password="nao-usada-no-teste",
            command_ttl_seconds=120,
        )
        self.db = Database(":memory:")
        self.publisher = FakePublisher()
        self.service = GatewayService(self.config, self.db, self.publisher)
        self.owner = self.service.authenticate("dono", "senha-de-teste-123")
        self.assertIsNotNone(self.owner)
        self.device = self.service.bind_device(
            self.owner["id"], "vesta-abc123", "Vesta da sala"
        )

    def tearDown(self):
        self.db.close()

    def test_envelope_matches_firmware_contract(self):
        envelope = build_envelope(
            "vesta-abc123", "system.status", 120, 10_000, now=1_000,
            command_id="cmd-teste-1",
        )
        self.assertEqual(
            envelope,
            {
                "version": 1,
                "command_id": "cmd-teste-1",
                "vesta_id": "vesta-abc123",
                "command": "system.status",
                "target": "self",
                "timeout_ms": 10_000,
                "expires_at": 1_120,
                "params": {},
            },
        )

    def test_status_round_trip_redacts_house_ip(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "system.status"
        )
        self.assertEqual(command["status"], "sent")
        topic, envelope, qos = self.publisher.messages[0]
        self.assertEqual(topic, "vesta/vesta-abc123/cmd")
        self.assertEqual(qos, 1)
        self.assertEqual(envelope["command_id"], command["command_id"])

        for status in ("received", "processing"):
            self.assertTrue(
                self.service.handle_mqtt_message(
                    "vesta/vesta-abc123/resp",
                    json.dumps(
                        {
                            "version": 1,
                            "command_id": command["command_id"],
                            "vesta_id": "vesta-abc123",
                            "command": "system.status",
                            "target": "self",
                            "status": status,
                            "timestamp": 1_001,
                        }
                    ).encode(),
                )
            )

        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                json.dumps(
                    {
                        "version": 1,
                        "command_id": command["command_id"],
                        "vesta_id": "vesta-abc123",
                        "command": "system.status",
                        "target": "self",
                        "status": "success",
                        "timestamp": 1_002,
                        "data": {
                            "firmware_version": "0.2.0-stage2",
                            "verified": True,
                            "wifi": {
                                "connected": True,
                                "ip": "192.0.2.10",
                                "rssi_dbm": -61,
                            },
                        },
                    }
                ).encode(),
            )
        )

        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "success")
        self.assertNotIn("ip", final["response_data"]["wifi"])
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assertTrue(device["online"])
        self.assertNotIn("ip", device["last_status"]["wifi"])

    def test_ambiguous_duplicate_is_not_success(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "system.status"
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
                    "timestamp": 1_003,
                    "reason": "duplicate_after_ambiguous_interruption",
                    "data": {
                        "duplicate_of": command["command_id"],
                        "prior_state": "in_flight_interrupted",
                        "original_status": "unverified",
                        "ambiguous": True,
                    },
                }
            ).encode(),
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "duplicate")
        self.assertTrue(final["ambiguous"])
        self.assertTrue(final["needs_real_state_check"])
        self.assertNotEqual(final["status"], "success")

    def test_unknown_device_and_revoked_device_are_not_trusted(self):
        self.assertFalse(
            self.service.handle_mqtt_message(
                "vesta/vesta-000001/availability", b'{"online":true}'
            )
        )
        self.service.revoke_device(self.owner["id"], "vesta-abc123")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "system.status"
            )
        self.assertEqual(raised.exception.code, "device_revoked")

    def test_future_commands_are_closed_until_implemented(self):
        # device.wake/device.power.on entraram na Etapa 4; desligar e
        # atualizar firmware continuam previstos, não implementados.
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.power.off"
            )
        self.assertEqual(raised.exception.code, "command_not_implemented_yet")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "net.proxy.tcp"
            )
        self.assertEqual(raised.exception.code, "unknown_command")


if __name__ == "__main__":
    unittest.main()
