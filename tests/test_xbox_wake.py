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
    "192.0.2.99",
    "aa:bb:cc:dd:ee:ff",
    "REDE-DA-CASA",
    "xbox.local",
    "192.0.2.99:5050",
    "LIVE-ID-DE-TESTE-1234567890",
)


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


def xbox_payload(command_id, status="success", reason=None, data=None,
                 command="device.wake"):
    message = {
        "version": 1,
        "command_id": command_id,
        "vesta_id": "vesta-abc123",
        "command": command,
        "target": "xbox-series-s",
        "status": status,
        "timestamp": 1_030,
        # Campo extra de topo com endereço e Live ID: não pode persistir.
        "debug_address": "192.0.2.99:5050",
        "network": "REDE-DA-CASA",
        "live_id": "LIVE-ID-DE-TESTE-1234567890",
    }
    if reason is not None:
        message["reason"] = reason
    if data is not None:
        message["data"] = data
    return json.dumps(message).encode()


class XboxWakeTests(unittest.TestCase):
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

    def wake(self, command="device.wake", target="xbox-series-s", action="wake",
             app=None, media=None):
        return self.service.create_command(
            self.owner["id"], "vesta-abc123", command, target, action, app, media
        )

    def test_wake_and_power_on_envelopes(self):
        for command_name in ("device.wake", "device.power.on"):
            for action in ("wake", None):
                command = self.wake(command_name, "xbox-series-s", action)
                topic, envelope, qos = self.publisher.messages[-1]
                self.assertEqual(topic, "vesta/vesta-abc123/cmd")
                self.assertEqual(qos, 1)
                self.assertEqual(envelope["command"], command_name)
                # Só o valor canônico do alvo sai do gateway.
                self.assertEqual(envelope["target"], "xbox-series-s")
                self.assertEqual(envelope["params"], {"action": "wake"})
                self.assertEqual(envelope["timeout_ms"], 15_000)
                # Validade curta abaixo do teto de 300 s, mesmo com a
                # configuração no teto.
                self.assertLessEqual(
                    envelope["expires_at"] - command["created_at"], 120
                )
                self.assertLess(envelope["expires_at"] - command["created_at"], 300)
                self.assertEqual(command["target"], "xbox-series-s")
                self.assertEqual(command["action"], "wake")
                self.assertIsNone(command["app"])
                self.assertIsNone(command["media"])
                self.assertEqual(command["status"], "sent")

        envelope = build_envelope(
            "vesta-abc123", "device.wake", 300, 15_000, now=1_000,
            command_id="cmd-xbox-1", target="xbox-series-s",
        )
        self.assertEqual(envelope["expires_at"], 1_120)
        self.assertEqual(envelope["target"], "xbox-series-s")
        self.assertEqual(envelope["params"], {"action": "wake"})

        # O Fire TV continua como antes: padrão, navegação e apelidos.
        command = self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.wake"
        )
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["target"], "fire-tv-stick")
        self.assertEqual(envelope["params"], {"action": "wake"})
        self.assertEqual(command["target"], "fire-tv-stick")
        for key in ("up", "down", "left", "right", "select", "back", "home"):
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.wake",
                "fire-tv-stick", key,
            )
            _, envelope, _ = self.publisher.messages[-1]
            self.assertEqual(envelope["target"], "fire-tv-stick")
            self.assertEqual(envelope["params"], {"action": key})

    def test_target_and_action_outside_closed_lists_are_refused(self):
        # Echo Dot bloqueado sem tentativa; nenhum alvo vira endereço,
        # nome amigável ou Live ID.
        for target in (
            "echo-dot", "xbox", "Xbox Series S", "sala-de-estar",
            "192.0.2.99", "192.0.2.99:5050",
            "LIVE-ID-DE-TESTE-1234567890", "",
        ):
            with self.assertRaises(GatewayError) as raised:
                self.wake("device.wake", target)
            self.assertEqual(raised.exception.code, "unknown_target")
            with self.assertRaises(GatewayError) as raised:
                self.wake("device.power.on", target)
            self.assertEqual(raised.exception.code, "unknown_target")

        # No Xbox só wake: navegação do Fire TV, shell e tipo errado
        # são recusados nos dois comandos.
        for action in (
            "up", "down", "left", "right", "select", "ok", "confirm",
            "back", "home", "shell", "reboot", "power_off", "", 26,
            {"action": "wake"},
        ):
            for command_name in ("device.wake", "device.power.on"):
                with self.assertRaises(GatewayError) as raised:
                    self.wake(command_name, "xbox-series-s", action)
                self.assertEqual(raised.exception.code, "unknown_action")

        # Aplicativo e mídia não entram no acordar do Xbox; acordar o
        # Xbox não entra em comando de aplicativo ou mídia. Nada foi
        # publicado nas recusas acima.
        with self.assertRaises(GatewayError) as raised:
            self.wake("device.wake", "xbox-series-s", "wake", app="prime-video")
        self.assertEqual(raised.exception.code, "unknown_app")
        with self.assertRaises(GatewayError) as raised:
            self.wake("device.wake", "xbox-series-s", "wake", media="demo-video")
        self.assertEqual(raised.exception.code, "unknown_media")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.app.open",
                "xbox-series-s", None, "prime-video",
            )
        self.assertEqual(raised.exception.code, "unknown_target")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.media",
                "xbox-series-s", "play", None, "demo-video",
            )
        self.assertEqual(raised.exception.code, "unknown_target")
        self.assertEqual(self.publisher.messages, [])

    def test_success_only_with_state_confirmed_and_clean_data(self):
        command = self.wake()
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                xbox_payload(
                    command["command_id"],
                    data={
                        "state_confirmed": True,
                        "ip": "192.0.2.99",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "ssid": "REDE-DA-CASA",
                        "hostname": "xbox.local",
                        "address": "192.0.2.99:5050",
                        "live_id": "LIVE-ID-DE-TESTE-1234567890",
                        "xbox_live_id": "LIVE-ID-DE-TESTE-1234567890",
                        "network": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "success")
        self.assertEqual(final["target"], "xbox-series-s")
        self.assertEqual(final["action"], "wake")
        self.assertEqual(
            final["response_data"],
            {
                "target": "xbox-series-s",
                "action": "wake",
                "state_confirmed": True,
            },
        )
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assert_no_house_addressing(json.dumps(final), json.dumps(device))

    def test_live_id_not_learned_is_honest_unverified(self):
        command = self.wake()
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                xbox_payload(
                    command["command_id"],
                    status="unverified",
                    reason="xbox_live_id_not_learned",
                    data={
                        "state_confirmed": False,
                        "live_id": "LIVE-ID-DE-TESTE-1234567890",
                        "ip": "192.0.2.99",
                        "ssid": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "unverified")
        self.assertNotEqual(final["status"], "success")
        self.assertEqual(final["reason"], "xbox_live_id_not_learned")
        self.assertFalse(final["response_data"]["state_confirmed"])
        self.assert_no_house_addressing(json.dumps(final))

    def test_wake_not_confirmed_is_honest_unverified(self):
        command = self.wake("device.power.on")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                xbox_payload(
                    command["command_id"],
                    status="unverified",
                    reason="xbox_wake_not_confirmed",
                    data={
                        "state_confirmed": False,
                        "live_id": "LIVE-ID-DE-TESTE-1234567890",
                        "ip": "192.0.2.99",
                        "ssid": "REDE-DA-CASA",
                    },
                    command="device.power.on",
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "unverified")
        self.assertNotEqual(final["status"], "success")
        self.assertEqual(final["reason"], "xbox_wake_not_confirmed")
        self.assertFalse(final["response_data"]["state_confirmed"])
        self.assert_no_house_addressing(json.dumps(final))

    def test_ambiguous_duplicate_never_succeeds(self):
        command = self.wake()
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                xbox_payload(
                    command["command_id"],
                    status="duplicate",
                    reason="duplicate_after_ambiguous_interruption",
                    data={
                        "ambiguous": True,
                        "original_status": "unverified",
                        "state_confirmed": True,
                        "live_id": "LIVE-ID-DE-TESTE-1234567890",
                        "ip": "192.0.2.99",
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
        command = self.wake()
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            xbox_payload(
                command["command_id"],
                status="failed",
                reason="falha em REDE-DA-CASA 192.0.2.99",
                data={"state_confirmed": False},
            ),
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["reason"], "reason_redacted")
        self.assert_no_house_addressing(json.dumps(final))

    def test_no_response_in_time_becomes_timeout(self):
        command = self.wake()
        expired = self.service.expire_stale_commands(
            now=command["created_at"] + 31
        )
        self.assertEqual(expired, 1)
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "timeout")
        self.assertEqual(final["reason"], "gateway_no_final_response")

    def test_revoked_unit_cannot_wake_xbox(self):
        self.service.revoke_device(self.owner["id"], "vesta-abc123")
        with self.assertRaises(GatewayError) as raised:
            self.wake()
        self.assertEqual(raised.exception.code, "device_revoked")
        self.assertEqual(self.publisher.messages, [])


class XboxWakeHttpTests(unittest.TestCase):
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

    def test_extra_field_and_free_address_are_refused(self):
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
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "wake", "params": {"action": "wake"}},
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "wake", "live_id": "LIVE-ID-DE-TESTE-1234567890"},
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "wake", "address": "192.0.2.99:5050"},
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "up"},
            {"command": "device.power.on", "target": "xbox-series-s",
             "action": "home"},
            {"command": "device.wake", "target": "echo-dot",
             "action": "wake"},
            {"command": "device.wake", "target": "192.0.2.99:5050",
             "action": "wake"},
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "wake", "app": "prime-video"},
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "wake", "media": "demo-video"},
        ):
            status, _, data = self.request(
                "POST", "/api/devices/vesta-abc123/commands", body, auth
            )
            self.assertEqual(status, 422, body)
            self.assertIn(
                data["error"],
                {
                    "unknown_field",
                    "unknown_action",
                    "unknown_target",
                    "unknown_app",
                    "unknown_media",
                },
            )
        self.assertEqual(self.publisher.messages, [])

        for body in (
            {"command": "device.wake", "target": "xbox-series-s",
             "action": "wake"},
            {"command": "device.power.on", "target": "xbox-series-s"},
        ):
            status, _, data = self.request(
                "POST", "/api/devices/vesta-abc123/commands", body, auth
            )
            self.assertEqual(status, 202)
            self.assertEqual(data["command"]["target"], "xbox-series-s")
            self.assertEqual(data["command"]["action"], "wake")
            _, envelope, _ = self.publisher.messages[-1]
            self.assertEqual(envelope["target"], "xbox-series-s")
            self.assertEqual(envelope["params"], {"action": "wake"})


class XboxWakeFrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_wake_button_in_xbox_panel(self):
        self.assertIn("Acordar Xbox", self.js)
        self.assertIn('data-action="xbox-wake"', self.js)
        self.assertIn('command: "device.wake"', self.js)
        self.assertIn('target: "xbox-series-s"', self.js)
        self.assertIn('action: "wake"', self.js)
        self.assertIn("xboxControl(device, xboxCommands || [])", self.js)
        self.assertIn(".xbox-actions", self.css)
        self.assertIn(".xbox-state", self.css)

    def test_honest_xbox_states(self):
        for label in (
            "state_confirmed",
            "xbox_live_id_not_learned",
            "xbox_wake_not_confirmed",
            "Xbox ainda não aprendido",
            "sem confirmação de que o Xbox ligou",
            "Ligue o Xbox uma vez, toque em Procurar aparelhos para a Vesta aprender",
            "Economia de Energia",
            "o Xbox está ligado e o estado foi conferido",
            "nada aqui presume que ele ligou",
            "Xbox · acordar",
        ):
            self.assertIn(label, self.js)
        # Nada de endereço da casa nem identificador do console no frontend.
        for forbidden in ("last_ip", "mac_address", "xbox_address", "data.live_id",
                          "5050"):
            self.assertNotIn(forbidden, self.js)


if __name__ == "__main__":
    unittest.main()
