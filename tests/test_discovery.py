import json
import unittest
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import GatewayError, GatewayService, build_envelope, clean_reported_devices
from app.security import hash_password

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


def discovery_payload(command_id, devices, status="success", command="device.discover"):
    return json.dumps(
        {
            "version": 1,
            "command_id": command_id,
            "vesta_id": "vesta-abc123",
            "command": command,
            "status": status,
            "timestamp": 1_010,
            "data": {"devices": devices},
        }
    ).encode()


class DiscoveryTests(unittest.TestCase):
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

    def test_discover_and_presence_envelopes(self):
        discover = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.discover"
        )
        topic, envelope, qos = self.publisher.messages[-1]
        self.assertEqual(topic, "vesta/vesta-abc123/cmd")
        self.assertEqual(qos, 1)
        self.assertEqual(envelope["command"], "device.discover")
        self.assertEqual(envelope["target"], "lan")
        self.assertEqual(envelope["timeout_ms"], 10_000)
        self.assertEqual(envelope["params"], {})
        # Validade curta abaixo do teto de 300 s, mesmo com config no teto.
        self.assertLessEqual(envelope["expires_at"] - discover["created_at"], 120)
        self.assertLess(envelope["expires_at"] - discover["created_at"], 300)

        presence = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.presence"
        )
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["target"], "all")
        self.assertEqual(envelope["timeout_ms"], 6_000)
        self.assertEqual(presence["status"], "sent")

        specific = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.presence", "echo-dot"
        )
        self.assertEqual(specific["target"], "echo-dot")

        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.discover", "192.0.2.1"
            )
        self.assertEqual(raised.exception.code, "unknown_target")

        envelope = build_envelope(
            "vesta-abc123", "device.discover", 300, 10_000, now=1_000,
            command_id="cmd-disc-1",
        )
        self.assertEqual(envelope["expires_at"], 1_120)
        self.assertEqual(envelope["target"], "lan")

    def test_discovery_round_trip_cleans_house_addressing(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.discover"
        )
        devices = [
            {
                "name": "Xbox da sala",
                "type": "xbox",
                "state": "present",
                "confidence": "confirmed",
                "last_confirmed_ago_s": 3,
                "simulated": False,
                "local_control": "open",
                "ip": "192.0.2.50",
                "mac": "aa:bb:cc:dd:ee:ff",
                "ssid": "REDE-DA-CASA",
                "hostname": "xbox.local",
            },
            {
                "name": "Tomada simulada",
                "type": "outlet",
                "state": "present",
                "confidence": "confirmed",
                "last_confirmed_ago_s": 0,
                "simulated": True,
                "local_control": "open",
            },
            {
                "name": "Echo Dot 192.0.2.60",
                "type": "echo_dot",
                "state": "present",
                "confidence": "probable",
                "last_confirmed_ago_s": 9,
                "simulated": False,
                "local_control": "open",
            },
        ]
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                discovery_payload(command["command_id"], devices),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "success")

        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        reported = device["reported_devices"]
        self.assertEqual(device["reported_devices_state"], "success")
        self.assertEqual(device["reported_devices_command"], "device.discover")
        self.assertIsNotNone(device["reported_devices_at"])
        by_type = {d["type"]: d for d in reported}
        self.assertEqual(set(by_type), {"xbox", "outlet", "echo"})
        for item in reported:
            self.assertEqual(
                set(item),
                {
                    "name",
                    "type",
                    "state",
                    "confidence",
                    "last_confirmed_ago_s",
                    "simulated",
                    "local_control",
                },
            )
        self.assertEqual(by_type["xbox"]["confidence"], "confirmed")
        # Simulado nunca confirmado de verdade; Echo sempre fechado.
        self.assertTrue(by_type["outlet"]["simulated"])
        self.assertNotEqual(by_type["outlet"]["confidence"], "confirmed")
        self.assertEqual(by_type["outlet"]["local_control"], "simulated")
        self.assertEqual(by_type["echo"]["local_control"], "closed")

        blob = json.dumps(device) + json.dumps(final)
        for forbidden in ("192.0.2.50", "192.0.2.60", "aa:bb:cc", "REDE-DA-CASA", "xbox.local"):
            self.assertNotIn(forbidden, blob)
        events = self.db.query_all("SELECT payload_json FROM command_events")
        event_blob = " ".join(row["payload_json"] for row in events)
        for forbidden in ("192.0.2.50", "aa:bb:cc", "REDE-DA-CASA"):
            self.assertNotIn(forbidden, event_blob)

    def test_presence_replaces_list_and_empty_is_honest(self):
        discover = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.discover"
        )
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            discovery_payload(
                discover["command_id"],
                [
                    {
                        "name": "Chromecast",
                        "type": "chromecast",
                        "state": "present",
                        "confidence": "confirmed",
                        "last_confirmed_ago_s": 1,
                        "simulated": False,
                        "local_control": "open",
                    }
                ],
            ),
        )
        presence = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.presence"
        )
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            discovery_payload(
                presence["command_id"],
                [
                    {
                        "name": "Chromecast",
                        "type": "chromecast",
                        "state": "absent",
                        "confidence": "confirmed",
                        "last_confirmed_ago_s": 140,
                        "simulated": False,
                        "local_control": "open",
                    }
                ],
                command="device.presence",
            ),
        )
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assertEqual(device["reported_devices"][0]["state"], "absent")

        again = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.discover"
        )
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp", discovery_payload(again["command_id"], [])
        )
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assertEqual(device["reported_devices"], [])

    def test_ambiguous_duplicate_does_not_update_list_or_succeed(self):
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.discover"
        )
        payload = json.dumps(
            {
                "version": 1,
                "command_id": command["command_id"],
                "vesta_id": "vesta-abc123",
                "command": "device.discover",
                "status": "duplicate",
                "timestamp": 1_020,
                "reason": "duplicate_after_ambiguous_interruption",
                "data": {
                    "ambiguous": True,
                    "original_status": "unverified",
                    "devices": [
                        {
                            "name": "Xbox",
                            "type": "xbox",
                            "state": "present",
                            "confidence": "confirmed",
                            "last_confirmed_ago_s": 0,
                            "simulated": False,
                            "local_control": "open",
                        }
                    ],
                },
            }
        ).encode()
        self.assertTrue(self.service.handle_mqtt_message("vesta/vesta-abc123/resp", payload))
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "duplicate")
        self.assertTrue(final["needs_real_state_check"])
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assertEqual(device["reported_devices"], [])

    def test_unknown_and_revoked_units_are_not_trusted(self):
        self.assertFalse(
            self.service.handle_mqtt_message(
                "vesta/vesta-000001/resp",
                discovery_payload("cmd-x", []),
            )
        )
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.discover"
        )
        self.service.revoke_device(self.owner["id"], "vesta-abc123")
        self.assertFalse(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                discovery_payload(command["command_id"], []),
            )
        )
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.presence"
            )
        self.assertEqual(raised.exception.code, "device_revoked")
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assertEqual(device["reported_devices"], [])

    def test_clean_reported_devices_allowlist(self):
        self.assertIsNone(clean_reported_devices({"count": 1}))
        self.assertEqual(clean_reported_devices({"devices": []}), [])
        cleaned = clean_reported_devices(
            {
                "reported_devices": [
                    {
                        "name": "Camera 10.0.0.9",
                        "type": "ip_camera",
                        "state": "presente",
                        "confidence": "provavel",
                        "last_confirmed_ago_s": 5,
                        "simulated": False,
                        "local_control": "unknown",
                        "ip": "10.0.0.9",
                    }
                ]
            }
        )
        self.assertEqual(cleaned[0]["type"], "camera")
        self.assertEqual(cleaned[0]["state"], "present")
        self.assertEqual(cleaned[0]["confidence"], "probable")
        self.assertNotIn("10.0.0.9", json.dumps(cleaned))


class MigrationTests(unittest.TestCase):
    def test_old_database_gains_reported_columns(self):
        import os
        import sqlite3
        import tempfile

        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(path)
        try:
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, device_id TEXT)")
            conn.commit()
            conn.close()
            db = Database(path)
            try:
                cols = {row[1] for row in db._conn.execute("PRAGMA table_info(devices)")}
            finally:
                db.close()
            self.assertTrue(
                {
                    "reported_devices_json",
                    "reported_devices_at",
                    "reported_devices_state",
                    "reported_devices_command",
                }
                <= cols
            )
        finally:
            if os.path.exists(path):
                os.unlink(path)


class DiscoveryFrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_search_button_and_honest_states(self):
        self.assertIn("Procurar aparelhos", self.js)
        self.assertIn("Conferir presença", self.js)
        self.assertIn('command: "device.discover"', self.js)
        self.assertIn('command: "device.presence"', self.js)
        for label in (
            "plugado e confirmado",
            "provável, ainda não confirmado",
            "simulado no protótipo",
            "fechado p/ comando local",
            "não confirmado agora",
        ):
            self.assertIn(label, self.js + self.html)
        self.assertIn("data-link-type", self.html)
        self.assertIn(".node.probable", self.css)
        self.assertIn(".tag.confirmed", self.css)

    def test_no_invented_device_lights_without_report(self):
        self.assertIn("reported_devices", self.js)
        self.assertIn("Nenhum aparelho reportado ainda", self.js)
        # Nada de endereço da casa no frontend da descoberta.
        for forbidden in ("last_ip", "mac_address", "reported.ip"):
            self.assertNotIn(forbidden, self.js)


if __name__ == "__main__":
    unittest.main()
