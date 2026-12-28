import json
import unittest
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import GatewayError, GatewayService, public_api_presentation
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
        session_secret="segredo-de-teste-com-mais-de-32-caracteres",
        cookie_secure=False,
        mqtt_enabled=False,
        mqtt_password="nao-usado",
        command_ttl_seconds=120,
    )
    db = Database(":memory:")
    publisher = FakePublisher()
    service = GatewayService(config, db, publisher)
    owner = service.authenticate("dono", "senha-de-teste-123")
    service.bind_device(owner["id"], "vesta-abc123", "Vesta da sala")
    return db, service, owner, publisher


def credential_for(service, owner, preset="command"):
    link = service.create_link_code(owner["id"], "vesta-abc123", "Meu Muse", preset)
    exchanged = service.exchange_link_code(link["code"])
    return service.authenticate_credential(exchanged["credential"]), exchanged


class MediaLibraryTests(unittest.TestCase):
    def setUp(self):
        self.db, self.service, self.owner, self.publisher = make_service()

    def tearDown(self):
        self.db.close()

    def add_video(self):
        return self.service.add_media_library_item(
            self.owner["id"], "vesta-abc123", "Show ao vivo",
            "https://media.example.invalid/show.mp4?token=segredo-do-dono",
        )

    def test_owner_registers_lists_and_removes_without_url_leak(self):
        item = self.add_video()
        self.assertEqual(item["slug"], "show-ao-vivo")
        self.assertEqual(item["media"], "lib:show-ao-vivo")
        self.assertTrue(item["playable"])
        listed = self.service.list_media_library(self.owner["id"], "vesta-abc123")
        blob = json.dumps(listed)
        self.assertNotIn("media.example.invalid", blob)
        self.assertNotIn("segredo-do-dono", blob)
        removed = self.service.remove_media_library_item(
            self.owner["id"], "vesta-abc123", item["id"]
        )
        self.assertEqual(removed["removed"]["slug"], "show-ao-vivo")
        self.assertEqual(
            self.service.list_media_library(self.owner["id"], "vesta-abc123")["items"],
            [],
        )

    def test_registration_refuses_unsafe_or_unsupported_sources(self):
        bad = [
            "http://media.example.invalid/show.mp4",
            "https://user:pass@media.example.invalid/show.mp4",
            "https://127.0.0.1/show.mp4",
            "https://casa.local/show.mp4",
            "https://media.example.invalid/filme.mkv",
            "https://media.example.invalid/pagina",
        ]
        for url in bad:
            with self.assertRaises(GatewayError, msg=url):
                self.service.add_media_library_item(
                    self.owner["id"], "vesta-abc123", "Teste", url
                )

    def test_youtube_registers_honest_and_play_refuses_without_publish(self):
        item = self.service.add_media_library_item(
            self.owner["id"], "vesta-abc123", "Vídeo favorito",
            "https://www.youtube.com/watch?v=abcdefghijk",
        )
        self.assertEqual(item["kind"], "youtube")
        self.assertEqual(item["state"], "requires_custom_receiver")
        self.assertFalse(item["playable"])
        credential, _ = credential_for(self.service, self.owner)
        with self.assertRaises(GatewayError) as raised:
            self.service.api_create_command(
                credential, "vesta-abc123", "device.media",
                "sala-de-estar", "play", None, "Vídeo favorito",
                "pedido-youtube-1",
            )
        self.assertEqual(raised.exception.code, "youtube_requires_custom_receiver")
        self.assertEqual(self.publisher.messages, [])

    def test_muse_lists_and_plays_by_name_with_typed_envelope(self):
        self.add_video()
        self.service.add_media_library_item(
            self.owner["id"], "vesta-abc123", "Música calma",
            "https://media.example.invalid/calma.mp3",
        )
        credential, _ = credential_for(self.service, self.owner)
        library = self.service.api_media_library(credential, "vesta-abc123")
        self.assertEqual(len(library["items"]), 2)
        self.assertNotIn("media.example.invalid", json.dumps(library))

        command = self.service.api_create_command(
            credential, "vesta-abc123", "device.media",
            "sala-de-estar", "play", None, "Show ao vivo",
            "pedido-show-ao-vivo-1",
        )
        self.assertEqual(command["media"], "lib:show-ao-vivo")
        self.assertEqual(command["media_title"], "Show ao vivo")
        self.assertNotIn("media.example.invalid", json.dumps(command))
        envelope = self.publisher.messages[-1][1]
        # Contrato da placa corrigida: params.item owner_library, sem
        # media/media_item nem chave extra.
        self.assertEqual(
            envelope["params"],
            {
                "action": "play",
                "item": {
                    "item_id": "show-ao-vivo",
                    "title": "Show ao vivo",
                    "media_type": "video",
                    "source_kind": "owner_library",
                    "media_url": "https://media.example.invalid/show.mp4?token=segredo-do-dono",
                    "mime_type": "video/mp4",
                    "stream_type": "buffered",
                },
            },
        )

        again = self.service.api_create_command(
            credential, "vesta-abc123", "device.media",
            "sala-de-estar", "play", None, "lib:show-ao-vivo",
            "pedido-show-ao-vivo-1",
        )
        self.assertEqual(again["command_id"], command["command_id"])
        self.assertEqual(len(self.publisher.messages), 1)

        stop = self.service.api_create_command(
            credential, "vesta-abc123", "device.media",
            "sala-de-estar", "stop", None, None, "pedido-parar-1",
        )
        self.assertIsNone(stop["media"])
        self.assertEqual(
            self.publisher.messages[-1][1]["params"], {"action": "stop"}
        )

    def test_unknown_library_and_free_url_refuse_without_publish(self):
        credential, _ = credential_for(self.service, self.owner)
        for media in ["lib:nao-existe", "https://media.example.invalid/x.mp4"]:
            with self.assertRaises(GatewayError):
                self.service.api_create_command(
                    credential, "vesta-abc123", "device.media",
                    "sala-de-estar", "play", None, media,
                    "pedido-invalido-1",
                )
        self.assertEqual(self.publisher.messages, [])

    def test_scope_and_revocation_gate_library(self):
        self.add_video()
        read_credential, _ = credential_for(self.service, self.owner, "read")
        with self.assertRaises(GatewayError) as raised:
            self.service.api_media_library(read_credential, "vesta-abc123")
        self.assertEqual(raised.exception.code, "out_of_scope")

        credential, exchanged = credential_for(self.service, self.owner)
        discovery = self.service.api_discovery(credential)
        self.assertEqual(discovery["media_library"]["items"][0]["slug"], "show-ao-vivo")
        media_entry = next(
            e for e in discovery["commands"] if e["command"] == "device.media"
        )
        self.assertEqual(
            media_entry["example_request"]["body"]["media"], "lib:show-ao-vivo"
        )
        self.service.revoke_credential(self.owner["id"], exchanged["credential_id"])
        with self.assertRaises(GatewayError) as raised:
            self.service.authenticate_credential(exchanged["credential"])
        self.assertEqual(raised.exception.code, "credential_revoked")

    def test_audio_item_and_demo_catalog_still_use_board_contract(self):
        self.service.add_media_library_item(
            self.owner["id"], "vesta-abc123", "Música calma",
            "https://media.example.invalid/calma.mp3",
        )
        credential, _ = credential_for(self.service, self.owner)
        self.service.api_create_command(
            credential, "vesta-abc123", "device.media",
            "sala-de-estar", "play", None, "lib:musica-calma",
            "pedido-musica-calma-1",
        )
        params = self.publisher.messages[-1][1]["params"]
        self.assertEqual(params["item"]["media_type"], "audio")
        self.assertEqual(params["item"]["mime_type"], "audio/mpeg")
        self.assertEqual(params["item"]["source_kind"], "owner_library")
        self.assertNotIn("media", params)
        self.assertNotIn("media_item", params)

        self.service.api_create_command(
            credential, "vesta-abc123", "device.media",
            "sala-de-estar", "play", None, "demo-audio",
            "pedido-demo-audio-1",
        )
        self.assertEqual(
            self.publisher.messages[-1][1]["params"],
            {"action": "play", "media": "demo-audio"},
        )

    def test_tampered_library_row_refuses_without_publish(self):
        item = self.add_video()
        credential, _ = credential_for(self.service, self.owner)
        for source_url, kind, content_type in [
            ("http://media.example.invalid/show.mp4", "video", "video/mp4"),
            ("https://user:pass@media.example.invalid/show.mp4", "video", "video/mp4"),
            ("https://127.0.0.1/show.mp4", "video", "video/mp4"),
            ("https://media.example.invalid/show.mp4", "audio", "audio/mpeg"),
        ]:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE media_library SET source_url = ?, kind = ?, "
                    "content_type = ? WHERE id = ?",
                    (source_url, kind, content_type, item["id"]),
                )
            with self.assertRaises(GatewayError) as raised:
                self.service.api_create_command(
                    credential, "vesta-abc123", "device.media",
                    "sala-de-estar", "play", None, "lib:show-ao-vivo",
                    "pedido-adulterado-1",
                )
            self.assertEqual(
                raised.exception.code, "invalid_media_library_item"
            )
        self.assertEqual(self.publisher.messages, [])

    def test_board_load_failure_reason_is_honest_and_kept(self):
        self.add_video()
        credential, _ = credential_for(self.service, self.owner)
        command = self.service.api_create_command(
            credential, "vesta-abc123", "device.media",
            "sala-de-estar", "play", None, "lib:show-ao-vivo",
            "pedido-falha-carga-1",
        )
        payload = json.dumps({
            "version": 1,
            "command_id": command["command_id"],
            "vesta_id": "vesta-abc123",
            "status": "failed",
            "reason": "media_load_failed",
            "data": {"playerState": "IDLE", "state_confirmed": False},
        }).encode()
        self.assertTrue(
            self.service.handle_mqtt_message(
                "vesta/vesta-abc123/resp", payload
            )
        )
        final = self.service.get_command(
            self.owner["id"], command["command_id"]
        )
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["outcome"], "failed")
        self.assertEqual(final["reason"], "media_load_failed")
        self.assertNotIn("media.example.invalid", json.dumps(final))

    def test_presentation_and_portal_teach_library_and_youtube_limit(self):
        presentation = public_api_presentation()
        blob = json.dumps(presentation, ensure_ascii=False)
        self.assertIn("/media-library", blob)
        self.assertIn("requires_custom_receiver", blob)
        self.assertIn("Nunca envie URL", presentation["document"])
        self.assertIn("Item direto cadastrado toca", presentation["document"])
        self.assertIn("YouTube cadastrado", presentation["document"])
        self.assertIn("não toca", presentation["document"])
        self.assertNotIn("vesta-abc123", blob)
        index = (STATIC / "index.html").read_text(encoding="utf-8")
        app_js = (STATIC / "app.js").read_text(encoding="utf-8")
        self.assertIn("Biblioteca de mídia", index)
        self.assertIn("receiver Cast customizado registrado", index)
        self.assertIn("media-library", app_js)
        self.assertIn("data-media-play", app_js)
        doc = (ROOT / "docs" / "biblioteca-midia-youtube.md").read_text(
            encoding="utf-8"
        )
        for needle in [
            "developers.google.com/cast/docs/registration",
            "developers.google.com/youtube/terms/required-minimum-functionality",
            "params.item",
            "owner_library",
            "media_load_failed",
        ]:
            self.assertIn(needle, doc)


if __name__ == "__main__":
    unittest.main()
