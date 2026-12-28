import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import (
    COMMAND_TARGETS,
    GatewayError,
    GatewayService,
    IMPLEMENTED_COMMANDS,
    public_api_presentation,
)
from app.security import hash_password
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


class PublicPresentationTests(unittest.TestCase):
    def test_presentation_teaches_without_any_home_data(self):
        presentation = public_api_presentation()
        blob = json.dumps(presentation, ensure_ascii=False)
        # Nenhum dado de casa, aparelho real, rede ou credencial: só o
        # espaço reservado vesta-xxxxxx e as listas fechadas genéricas.
        self.assertNotIn("vesta-abc123", blob)
        self.assertNotIn("Vesta da sala", blob)
        self.assertNotIn("192.0.2", blob)
        self.assertIn("vesta-xxxxxx", blob)
        self.assertEqual(presentation["presentation_path"] if "presentation_path" in presentation else presentation["paths"]["presentation_path"], "/v1")
        self.assertEqual(presentation["paths"]["link_path"], "/v1/link")
        self.assertEqual(presentation["paths"]["discovery_path"], "/v1/discovery")
        # Catálogo completo e fiel às listas que o gateway aceita.
        commands = {entry["command"]: entry for entry in presentation["commands"]}
        self.assertEqual(set(commands), IMPLEMENTED_COMMANDS)
        for command, entry in commands.items():
            self.assertEqual(set(entry["targets"]), COMMAND_TARGETS[command])
        self.assertEqual(
            set(commands["device.wake"]["actions_by_target"]["fire-tv-stick"]),
            {"wake", "up", "down", "left", "right", "select", "back", "home"},
        )
        self.assertEqual(
            commands["device.wake"]["actions_by_target"]["xbox-series-s"], ["wake"]
        )
        self.assertEqual(commands["device.app.open"]["apps"], ["paramount", "prime-video"])
        self.assertIn("action", commands["device.media"]["required_fields"])
        self.assertEqual(
            commands["device.media"]["media_items"],
            ["demo-audio", "demo-short", "demo-video"],
        )
        # Documento legível por assistente: vínculo, autenticação, rotas,
        # corpo fechado e os quatro desfechos honestos.
        document = presentation["document"]
        for needle in [
            "POST /v1/link",
            "Authorization: Bearer",
            "GET /v1/discovery",
            "idempotency_key",
            "confirmed",
            "unverified",
            "failed",
            "pending",
            "needs_real_state_check",
            "device.app.open",
            "prime-video",
        ]:
            self.assertIn(needle, document)


class DiscoveryServiceTests(unittest.TestCase):
    def setUp(self):
        self.config, self.db, self.publisher, self.service, self.owner = (
            make_service()
        )

    def tearDown(self):
        self.db.close()

    def test_exchange_teaches_presentation_and_scope_summary(self):
        link, exchanged, _ = link_credential(self.service, self.owner)
        self.assertEqual(link["presentation_path"], "/v1")
        self.assertEqual(link["link_path"], "/v1/link")
        self.assertEqual(link["discovery_path"], "/v1/discovery")
        self.assertEqual(exchanged["presentation_path"], "/v1")
        self.assertEqual(exchanged["discovery_path"], "/v1/discovery")
        self.assertEqual(
            exchanged["paths"]["commands_path"],
            "/v1/homes/vesta-abc123/commands",
        )
        summary = exchanged["what_you_can_do"]
        self.assertEqual(summary["home"], "vesta-abc123")
        self.assertEqual(set(summary["commands"]), IMPLEMENTED_COMMANDS)
        self.assertTrue(exchanged["next_steps"])

    def test_discovery_respects_scope_and_shows_ready_examples(self):
        _, _, credential = link_credential(
            self.service, self.owner, preset="read"
        )
        discovery = self.service.api_discovery(credential)
        self.assertEqual(discovery["home"], "vesta-abc123")
        self.assertEqual(discovery["reported_devices"], [])
        self.assertEqual(
            {entry["command"] for entry in discovery["commands"]},
            {"system.status", "device.discover", "device.presence"},
        )
        for example in discovery["examples"]:
            self.assertEqual(
                example["path"], "/v1/homes/vesta-abc123/commands?wait=15"
            )
            self.assertIn("Authorization", example["headers"])

        _, _, target_credential = link_credential(
            self.service,
            self.owner,
            preset=None,
            commands=["device.wake"],
            targets=["xbox-series-s"],
        )
        discovery = self.service.api_discovery(target_credential)
        self.assertEqual(len(discovery["commands"]), 1)
        entry = discovery["commands"][0]
        self.assertEqual(entry["targets"], ["xbox-series-s"])
        self.assertEqual(entry["actions_by_target"], {"xbox-series-s": ["wake"]})
        self.assertEqual(entry["example_request"]["body"]["target"], "xbox-series-s")
        self.assertNotIn("192.0.2", json.dumps(discovery))

    def test_revoked_credential_gets_no_discovery(self):
        _, exchanged, _ = link_credential(self.service, self.owner)
        self.service.revoke_credential(
            self.owner["id"], exchanged["credential_id"]
        )
        with self.assertRaises(GatewayError) as raised:
            credential = self.service.authenticate_credential(
                exchanged["credential"]
            )
            self.service.api_discovery(credential)
        self.assertEqual(raised.exception.code, "credential_revoked")
        self.assertEqual(self.publisher.messages, [])


class DiscoveryHttpTests(unittest.TestCase):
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
        return response.status, dict(response.getheaders()), raw

    def request_json(self, method, path, body=None, headers=None):
        status, headers, raw = self.request(method, path, body, headers)
        return status, headers, json.loads(raw or b"{}")

    def test_public_presentation_over_http_without_auth_or_home_data(self):
        status, _, data = self.request_json("GET", "/v1")
        self.assertEqual(status, 200)
        blob = json.dumps(data, ensure_ascii=False)
        self.assertNotIn("vesta-abc123", blob)
        self.assertNotIn("Vesta da sala", blob)
        self.assertIn("document", data)

        status, headers, raw = self.request(
            "GET", "/v1", headers={"Accept": "text/markdown"}
        )
        self.assertEqual(status, 200)
        self.assertIn("text/markdown", headers["Content-Type"])
        self.assertIn("POST /v1/link", raw.decode("utf-8"))
        self.assertNotIn("vesta-abc123", raw.decode("utf-8"))

    def test_new_claude_links_and_discovers_over_http(self):
        # Um Muse sem conhecimento prévio: lê a apresentação, troca o
        # código que a pessoa colou e descobre a casa pela rota nova.
        status, _, presentation = self.request_json("GET", "/v1")
        self.assertEqual(status, 200)
        link_path = presentation["paths"]["link_path"]
        discovery_path = presentation["paths"]["discovery_path"]

        link = self.service.create_link_code(
            self.owner["id"], "vesta-abc123", "Meu Muse", "command"
        )
        status, _, exchanged = self.request_json(
            "POST", link_path, {"code": link["code"]}
        )
        self.assertEqual(status, 201)
        self.assertEqual(exchanged["presentation_path"], "/v1")
        self.assertEqual(
            set(exchanged["what_you_can_do"]["commands"]), IMPLEMENTED_COMMANDS
        )
        auth = {"Authorization": f"Bearer {exchanged['credential']}"}

        status, _, discovery = self.request_json(
            "GET", discovery_path, headers=auth
        )
        self.assertEqual(status, 200)
        self.assertEqual(discovery["home"], "vesta-abc123")
        self.assertEqual(
            {entry["command"] for entry in discovery["commands"]},
            IMPLEMENTED_COMMANDS,
        )
        self.assertTrue(discovery["examples"])

        # Sem credencial e com credencial revogada, nada de descoberta.
        status, _, data = self.request_json("GET", discovery_path)
        self.assertEqual(status, 401)
        self.service.revoke_credential(
            self.owner["id"], exchanged["credential_id"]
        )
        status, _, data = self.request_json(
            "GET", discovery_path, headers=auth
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["error"], "credential_revoked")

    def test_portal_shows_ready_instruction_to_paste(self):
        index = (STATIC / "index.html").read_text(encoding="utf-8")
        app_js = (STATIC / "app.js").read_text(encoding="utf-8")
        self.assertIn("Instrução pronta para colar no seu Muse", index)
        self.assertIn('id="muse-instruction"', index)
        self.assertIn("Copiar instrução", index)
        self.assertIn("presentation_path", app_js)
        self.assertIn("window.location.origin", app_js)
        self.assertIn("Vincule-se à minha Vesta", app_js)
        self.assertIn("navigator.clipboard", app_js)


if __name__ == "__main__":
    unittest.main()
