import json
import unittest
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import (
    COMMAND_TARGETS,
    GatewayService,
    integration_status,
    public_api_presentation,
)
from app.security import hash_password

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "app" / "static"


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
        session_secret="segredo-de-teste",
        cookie_secure=False,
        mqtt_enabled=False,
        mqtt_password="",
        command_ttl_seconds=120,
    )
    db = Database(":memory:")
    service = GatewayService(config, db, FakePublisher())
    owner = service.authenticate("dono", "senha-de-teste-123")
    service.bind_device(owner["id"], "vesta-abc123", "Vesta da sala")
    return db, service, owner


class IntegrationStatusTests(unittest.TestCase):
    def test_status_only_promises_what_was_proven(self):
        by_id = {item["id"]: item for item in integration_status()}
        self.assertEqual(
            set(by_id),
            {"amazon-fire-tv", "amazon-echo-dot", "google-chromecast-cast", "youtube-chromecast", "google-home"},
        )
        self.assertEqual(by_id["amazon-fire-tv"]["state"], "local_proven_with_limit")
        self.assertIn("unverified", by_id["amazon-fire-tv"]["limit"])
        self.assertIn("app_open_not_confirmed", by_id["amazon-fire-tv"]["limit"])
        self.assertEqual(
            by_id["amazon-echo-dot"]["state"], "closed_no_official_direct_command"
        )
        self.assertEqual(by_id["amazon-echo-dot"]["proven"], [])
        self.assertEqual(
            by_id["google-home"]["state"],
            "not_implemented_requires_account_and_certification",
        )
        self.assertEqual(by_id["google-home"]["proven"], [])
        self.assertEqual(
            by_id["youtube-chromecast"]["state"],
            "not_implemented_requires_cast_registration",
        )
        self.assertEqual(by_id["youtube-chromecast"]["proven"], [])
        blob = json.dumps(by_id, ensure_ascii=False).lower()
        for forbidden in ["senha amazon guardada", "cookie guardado", "comandar o echo livremente funciona"]:
            self.assertNotIn(forbidden, blob)

    def test_echo_is_never_a_command_target(self):
        for command, targets in COMMAND_TARGETS.items():
            if command == "device.presence":
                continue  # presença conhecida, não comando
            self.assertNotIn("echo-dot", targets, command)

    def test_presentation_and_document_carry_limits_without_home_data(self):
        presentation = public_api_presentation()
        self.assertEqual(
            [i["id"] for i in presentation["integrations"]],
            [i["id"] for i in integration_status()],
        )
        blob = json.dumps(presentation, ensure_ascii=False)
        self.assertNotIn("vesta-abc123", blob)
        document = presentation["document"]
        for needle in [
            "Echo Dot: fechado para comando direto",
            "Google Home: não implementado",
            "Fire OS redireciona",
        ]:
            self.assertIn(needle, document)
        app_open = next(
            e for e in presentation["commands"] if e["command"] == "device.app.open"
        )
        self.assertIn("unverified", app_open["description"])

    def test_discovery_carries_integration_limits(self):
        db, service, owner = make_service()
        try:
            link = service.create_link_code(
                owner["id"], "vesta-abc123", "Meu Muse", "command"
            )
            exchanged = service.exchange_link_code(link["code"])
            credential = service.authenticate_credential(exchanged["credential"])
            discovery = service.api_discovery(credential)
            states = {i["id"]: i["state"] for i in discovery["integrations"]}
            self.assertEqual(states["amazon-echo-dot"], "closed_no_official_direct_command")
            self.assertEqual(
                states["google-home"],
                "not_implemented_requires_account_and_certification",
            )
        finally:
            db.close()

    def test_portal_copy_is_honest(self):
        index = (STATIC / "index.html").read_text(encoding="utf-8")
        app_js = (STATIC / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("abrem o aplicativo direto, sempre com confirmação", index)
        self.assertIn("sem confirmação de abertura", index)
        self.assertIn("Amazon e Google Home — o que é real", index)
        self.assertIn("não libera API oficial para comandar o Echo do cliente", index)
        self.assertIn("ainda não implementado", index)
        self.assertIn("tentativa honesta", app_js)
        self.assertIn("não guarda senha", app_js)

    def test_integration_doc_exists_with_sources_and_decisions(self):
        doc = (ROOT / "docs" / "integracoes-amazon-google.md").read_text(
            encoding="utf-8"
        )
        for needle in [
            "app_open_not_confirmed",
            "Login with Amazon entrega só",
            "Cloud-to-cloud",
            "Works with Google Home",
            "Decisão do dono",
            "https://developers.home.google.com/cloud-to-cloud/integration/create",
        ]:
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
