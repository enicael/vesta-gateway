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
    "192.0.2.88",
    "aa:bb:cc:dd:ee:ff",
    "REDE-DA-CASA",
    "chromecast.local",
    "192.0.2.88:8009",
    "https://exemplo.invalid/video.mp4",
)


class FakePublisher:
    connected = True

    def __init__(self):
        self.messages = []

    def publish(self, topic, payload, qos=1):
        self.messages.append((topic, json.loads(payload), qos))


def media_payload(command_id, status="success", reason=None, data=None):
    message = {
        "version": 1,
        "command_id": command_id,
        "vesta_id": "vesta-abc123",
        "command": "device.media",
        "target": "sala-de-estar",
        "status": status,
        "timestamp": 1_030,
        # Campo extra de topo com endereço da casa: não pode persistir.
        "debug_address": "192.0.2.88:8009",
        "network": "REDE-DA-CASA",
    }
    if reason is not None:
        message["reason"] = reason
    if data is not None:
        message["data"] = data
    return json.dumps(message).encode()


class ChromecastMediaTests(unittest.TestCase):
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

    def media(self, action="play", media="demo-video", target="sala-de-estar"):
        return self.service.create_command(
            self.owner["id"], "vesta-abc123", "device.media",
            target, action, None, media,
        )

    def test_media_envelopes(self):
        for item in ("demo-video", "demo-short", "demo-audio"):
            command = self.media("play", item)
            topic, envelope, qos = self.publisher.messages[-1]
            self.assertEqual(topic, "vesta/vesta-abc123/cmd")
            self.assertEqual(qos, 1)
            self.assertEqual(envelope["command"], "device.media")
            # Só o valor canônico do alvo sai do gateway.
            self.assertEqual(envelope["target"], "sala-de-estar")
            self.assertEqual(
                envelope["params"], {"action": "play", "media": item}
            )
            self.assertEqual(envelope["timeout_ms"], 15_000)
            # Validade curta abaixo do teto de 300 s, mesmo com config no teto.
            self.assertLessEqual(envelope["expires_at"] - command["created_at"], 120)
            self.assertLess(envelope["expires_at"] - command["created_at"], 300)
            self.assertEqual(command["action"], "play")
            self.assertEqual(command["media"], item)
            self.assertIsNone(command["app"])
            self.assertEqual(command["status"], "sent")

        # Mídia é opcional com play; stop vai só com a ação, sem outra chave.
        command = self.media("play", None)
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["params"], {"action": "play"})
        self.assertIsNone(command["media"])

        command = self.media("stop", None)
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["params"], {"action": "stop"})
        self.assertEqual(command["action"], "stop")
        self.assertIsNone(command["media"])

        envelope = build_envelope(
            "vesta-abc123", "device.media", 300, 15_000, now=1_000,
            command_id="cmd-media-1", action="play", media="demo-audio",
        )
        self.assertEqual(envelope["expires_at"], 1_120)
        self.assertEqual(envelope["target"], "sala-de-estar")
        self.assertEqual(
            envelope["params"], {"action": "play", "media": "demo-audio"}
        )

    def test_action_media_and_target_outside_closed_lists_are_refused(self):
        # Echo Dot bloqueado sem tentativa; nenhum alvo vira endereço.
        for target in (
            "echo-dot", "fire-tv-stick", "Sala de estar",
            "192.0.2.88", "192.0.2.88:8009", "",
        ):
            with self.assertRaises(GatewayError) as raised:
                self.media("play", "demo-video", target)
            self.assertEqual(raised.exception.code, "unknown_target")

        # Ação é obrigatória e fechada: ausência, tecla do Fire TV e
        # tipo errado são recusados.
        for action in (None, "pause", "wake", "home", "", 123):
            with self.assertRaises(GatewayError) as raised:
                self.media(action, "demo-video")
            self.assertEqual(raised.exception.code, "unknown_action")

        # Só a mídia da tabela fixa: nome livre, URL, endereço e tipo
        # errado são recusados; mídia com stop também, porque o
        # firmware recusa chave fora do contrato.
        for item in (
            "youtube",
            "demo",
            "https://exemplo.invalid/video.mp4",
            "192.0.2.88:8009",
            "",
            123,
            {"media": "demo-video"},
        ):
            with self.assertRaises(GatewayError) as raised:
                self.media("play", item)
            self.assertEqual(raised.exception.code, "unknown_media")
        with self.assertRaises(GatewayError) as raised:
            self.media("stop", "demo-video")
        self.assertEqual(raised.exception.code, "unknown_media")

        # Mídia não entra em comando que não toca mídia; aplicativo não
        # entra em device.media. Nada foi publicado.
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.wake",
                "fire-tv-stick", "wake", None, "demo-video",
            )
        self.assertEqual(raised.exception.code, "unknown_media")
        with self.assertRaises(GatewayError) as raised:
            self.service.create_command(
                self.owner["id"], "vesta-abc123", "device.media",
                "sala-de-estar", "play", "prime-video", "demo-video",
            )
        self.assertEqual(raised.exception.code, "unknown_app")
        self.assertEqual(self.publisher.messages, [])

    def test_play_success_only_with_playing_confirmation(self):
        command = self.media("play", "demo-video")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                media_payload(
                    command["command_id"],
                    data={
                        "playerState": "PLAYING",
                        "state_confirmed": True,
                        "url": "https://exemplo.invalid/video.mp4",
                        "ip": "192.0.2.88",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "ssid": "REDE-DA-CASA",
                        "hostname": "chromecast.local",
                        "address": "192.0.2.88:8009",
                        "network": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "success")
        self.assertEqual(final["action"], "play")
        self.assertEqual(final["media"], "demo-video")
        self.assertEqual(
            final["response_data"],
            {
                "target": "sala-de-estar",
                "action": "play",
                "media": "demo-video",
                "state_confirmed": True,
                "player_state": "PLAYING",
            },
        )
        device = self.service.get_device(self.owner["id"], "vesta-abc123")
        self.assert_no_house_addressing(json.dumps(final), json.dumps(device))

    def test_stop_success_only_with_stopped_confirmation(self):
        command = self.media("stop", None)
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                media_payload(
                    command["command_id"],
                    data={
                        "playerState": "IDLE",
                        "stopped": True,
                        "state_confirmed": True,
                        "ip": "192.0.2.88",
                        "ssid": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "success")
        self.assertEqual(final["action"], "stop")
        self.assertIsNone(final["media"])
        self.assertEqual(
            final["response_data"],
            {
                "target": "sala-de-estar",
                "action": "stop",
                "state_confirmed": True,
                "player_state": "IDLE",
                "stopped": True,
            },
        )
        self.assert_no_house_addressing(json.dumps(final))

    def test_unverified_playback_not_confirmed_is_honest(self):
        command = self.media("play", "demo-short")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                media_payload(
                    command["command_id"],
                    status="unverified",
                    reason="playback_not_confirmed",
                    data={
                        "playerState": "BUFFERING",
                        "state_confirmed": False,
                        "ip": "192.0.2.88",
                        "ssid": "REDE-DA-CASA",
                    },
                ),
            )
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "unverified")
        self.assertNotEqual(final["status"], "success")
        self.assertEqual(final["reason"], "playback_not_confirmed")
        self.assertEqual(final["media"], "demo-short")
        self.assertEqual(final["response_data"]["player_state"], "BUFFERING")
        self.assertFalse(final["response_data"]["state_confirmed"])
        self.assert_no_house_addressing(json.dumps(final))

    def test_ambiguous_duplicate_never_succeeds(self):
        command = self.media("play", "demo-video")
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp",
                media_payload(
                    command["command_id"],
                    status="duplicate",
                    reason="duplicate_after_ambiguous_interruption",
                    data={
                        "ambiguous": True,
                        "original_status": "unverified",
                        "playerState": "PLAYING",
                        "state_confirmed": True,
                        "ip": "192.0.2.88",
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
        command = self.media("stop", None)
        self.service.handle_mqtt_message(
            "vesta/vesta-abc123/resp",
            media_payload(
                command["command_id"],
                status="failed",
                reason="falha em REDE-DA-CASA 192.0.2.88",
                data={"playerState": "PLAYING", "state_confirmed": False},
            ),
        )
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["reason"], "reason_redacted")
        self.assert_no_house_addressing(json.dumps(final))

    def test_no_response_in_time_becomes_timeout(self):
        command = self.media("play", "demo-audio")
        expired = self.service.expire_stale_commands(
            now=command["created_at"] + 31
        )
        self.assertEqual(expired, 1)
        final = self.service.get_command(self.owner["id"], command["command_id"])
        self.assertEqual(final["status"], "timeout")
        self.assertEqual(final["reason"], "gateway_no_final_response")

    def test_revoked_unit_cannot_play(self):
        self.service.revoke_device(self.owner["id"], "vesta-abc123")
        with self.assertRaises(GatewayError) as raised:
            self.media("play", "demo-video")
        self.assertEqual(raised.exception.code, "device_revoked")
        self.assertEqual(self.publisher.messages, [])


class ChromecastMediaHttpTests(unittest.TestCase):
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
            {"command": "device.media", "target": "sala-de-estar",
             "action": "play", "media": "demo-video",
             "params": {"action": "play", "media": "youtube"}},
            {"command": "device.media", "target": "sala-de-estar",
             "action": "play", "media": "demo-video",
             "url": "https://exemplo.invalid/video.mp4"},
            {"command": "device.media", "target": "sala-de-estar",
             "action": "play", "media": "youtube"},
            {"command": "device.media", "target": "sala-de-estar",
             "action": "stop", "media": "demo-video"},
            {"command": "device.media", "target": "echo-dot",
             "action": "play", "media": "demo-video"},
            {"command": "device.media", "target": "sala-de-estar",
             "media": "demo-video"},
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
                    "unknown_media",
                    "unknown_target",
                },
            )
        self.assertEqual(self.publisher.messages, [])

        status, _, data = self.request(
            "POST", "/api/devices/vesta-abc123/commands",
            {"command": "device.media", "target": "sala-de-estar",
             "action": "play", "media": "demo-video"},
            auth,
        )
        self.assertEqual(status, 202)
        self.assertEqual(data["command"]["action"], "play")
        self.assertEqual(data["command"]["media"], "demo-video")
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(
            envelope["params"], {"action": "play", "media": "demo-video"}
        )

        status, _, data = self.request(
            "POST", "/api/devices/vesta-abc123/commands",
            {"command": "device.media", "target": "sala-de-estar",
             "action": "stop"},
            auth,
        )
        self.assertEqual(status, 202)
        self.assertEqual(data["command"]["action"], "stop")
        self.assertIsNone(data["command"]["media"])
        _, envelope, _ = self.publisher.messages[-1]
        self.assertEqual(envelope["params"], {"action": "stop"})


class ChromecastMediaMigrationTests(unittest.TestCase):
    def test_old_commands_table_gains_media_column(self):
        import os
        import tempfile

        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(path)
        try:
            # Banco da Etapa 5: schema completo, ainda sem a coluna media.
            db = Database(path)
            db._conn.execute("ALTER TABLE commands DROP COLUMN media")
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
            self.assertIn("media", cols)
        finally:
            if os.path.exists(path):
                os.unlink(path)


class ChromecastMediaFrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_play_and_stop_buttons_in_chromecast_panel(self):
        self.assertIn("Tocar", self.js)
        self.assertIn("Parar", self.js)
        self.assertIn('data-action="cast-play"', self.js)
        self.assertIn('data-action="cast-stop"', self.js)
        self.assertIn('data-media="demo-video"', self.js)
        self.assertIn('command: "device.media"', self.js)
        self.assertIn('target: "sala-de-estar"', self.js)
        self.assertIn('action: "play"', self.js)
        self.assertIn('action: "stop"', self.js)
        self.assertIn("media: button.dataset.media", self.js)
        self.assertIn("castControl(device, castCommands || [])", self.js)
        self.assertIn(".cast-actions", self.css)
        self.assertIn(".cast-state", self.css)

    def test_honest_cast_states(self):
        for label in (
            "player_state",
            "PLAYING",
            "state_confirmed",
            "playback_not_confirmed",
            "stop_not_confirmed",
            "sem confirmação de reprodução",
            "sem confirmação de parada",
            "Sem confirmação completa de que o Chromecast está reproduzindo",
            "Sem confirmação completa de que o Chromecast parou",
            "está reproduzindo e o estado foi conferido",
            "parou e o estado foi conferido",
            "nada aqui presume que tocou",
            "Chromecast · tocar",
            "Chromecast · parar",
        ):
            self.assertIn(label, self.js)
        # Nada de endereço da casa nem mídia livre no frontend.
        for forbidden in ("last_ip", "mac_address", "cast_address", "8009",
                          "media_url"):
            self.assertNotIn(forbidden, self.js)


if __name__ == "__main__":
    unittest.main()
