import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from app.config import Config
from app.db import Database
from app.gateway import GatewayService, clean_reported_devices
from app.security import hash_password
from app.server import Application, make_handler

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


def firmware_device(name, type_, state, confidence, ago, simulated=False, local=None):
    """Item exatamente como o firmware Etapa 3 serializa (vesta_discovery.c):
    categoria genérica em type, nome em name, sem slug/kind/endereço."""
    item = {
        "name": name,
        "type": type_,
        "state": state,
        "confidence": confidence,
        "last_confirmed_ago_s": ago,
        "simulated": simulated,
    }
    if local is not None:
        item["local_control"] = local
    return item


class ReportedTypeTests(unittest.TestCase):
    def test_firmware_generic_types_become_map_types(self):
        # A lista real das telas de 27/12/2026, com os valores que a placa
        # manda: antes do alinhamento quase tudo virava "unknown".
        cleaned = clean_reported_devices(
            {
                "devices": [
                    firmware_device("Fire TV Stick", "media_player", "present", "high", 2),
                    firmware_device("Sala de estar", "media_player", "present", "high", 2),
                    firmware_device("Xbox Series S", "console", "present", "high", 2),
                    firmware_device("Echo Dot", "smart_speaker", "closed_for_local_command", "none", None, local="closed"),
                    firmware_device("Tomada Inteligente (Simulada)", "smart_plug", "simulated", "simulated", 0, simulated=True),
                    firmware_device("Interruptor Inteligente (Simulado)", "smart_switch", "simulated", "simulated", 0, simulated=True),
                ]
            }
        )
        by_name = {d["name"]: d for d in cleaned}
        self.assertEqual(by_name["Fire TV Stick"]["type"], "firetv")
        # Nome amigável só troca no Chromecast (fn= do mDNS): media_player
        # com nome de cômodo é o Chromecast dele, não chute.
        self.assertEqual(by_name["Sala de estar"]["type"], "chromecast")
        self.assertEqual(by_name["Xbox Series S"]["type"], "xbox")
        self.assertEqual(by_name["Echo Dot"]["type"], "echo")
        self.assertEqual(by_name["Echo Dot"]["state"], "closed")
        self.assertEqual(by_name["Echo Dot"]["local_control"], "closed")
        self.assertEqual(by_name["Tomada Inteligente (Simulada)"]["type"], "outlet")
        self.assertEqual(by_name["Interruptor Inteligente (Simulado)"]["type"], "outlet")
        for name in ("Tomada Inteligente (Simulada)", "Interruptor Inteligente (Simulado)"):
            self.assertTrue(by_name[name]["simulated"])
            self.assertEqual(by_name[name]["state"], "simulated")
            self.assertNotEqual(by_name[name]["confidence"], "confirmed")
        for name in ("Fire TV Stick", "Sala de estar", "Xbox Series S"):
            self.assertEqual(by_name[name]["state"], "present")
            self.assertEqual(by_name[name]["confidence"], "confirmed")

    def test_generic_console_and_media_player_variants(self):
        cleaned = clean_reported_devices(
            {
                "devices": [
                    firmware_device("PlayStation 4", "console", "standby", "high", 30),
                    firmware_device("Chromecast", "media_player", "expired", "low", 400),
                    firmware_device("Camera Wi-Fi 1", "camera", "present", "medium", 5),
                ]
            }
        )
        by_name = {d["name"]: d for d in cleaned}
        self.assertEqual(by_name["PlayStation 4"]["type"], "playstation")
        self.assertEqual(by_name["PlayStation 4"]["state"], "present")
        self.assertEqual(by_name["Chromecast"]["type"], "chromecast")
        self.assertEqual(by_name["Chromecast"]["state"], "absent")
        self.assertEqual(by_name["Camera Wi-Fi 1"]["type"], "camera")
        self.assertEqual(by_name["Camera Wi-Fi 1"]["confidence"], "probable")

    def test_old_stored_unknown_recovers_only_unambiguous_names(self):
        # Lista gravada antes do alinhamento já perdeu a categoria: nome
        # inequívoco recupera o tipo na leitura; nome de cômodo não chuta
        # e só se resolve na próxima procura, com a categoria da placa.
        cleaned = clean_reported_devices(
            {
                "devices": [
                    firmware_device("Fire TV Stick", "unknown", "present", "confirmed", 2),
                    firmware_device("Xbox Series S", "unknown", "present", "confirmed", 2),
                    firmware_device("Echo Dot", "unknown", "closed", "unknown", None, local="closed"),
                    firmware_device("Sala de estar", "unknown", "present", "confirmed", 2),
                ]
            }
        )
        by_name = {d["name"]: d for d in cleaned}
        self.assertEqual(by_name["Fire TV Stick"]["type"], "firetv")
        self.assertEqual(by_name["Xbox Series S"]["type"], "xbox")
        self.assertEqual(by_name["Echo Dot"]["type"], "echo")
        self.assertEqual(by_name["Sala de estar"]["type"], "unknown")

    def test_classification_opens_no_address_breach(self):
        cleaned = clean_reported_devices(
            {
                "devices": [
                    {
                        **firmware_device("Sala de estar", "media_player", "present", "high", 1),
                        "ip": "192.0.2.77",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "ssid": "REDE-DA-CASA",
                        "hostname": "chromecast.local",
                        "slug": "chromecast",
                        "kind": "chromecast",
                    }
                ]
            }
        )
        self.assertEqual(cleaned[0]["type"], "chromecast")
        self.assertEqual(
            set(cleaned[0]),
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
        blob = json.dumps(cleaned)
        for forbidden in ("192.0.2.77", "aa:bb:cc", "REDE-DA-CASA", "chromecast.local"):
            self.assertNotIn(forbidden, blob)


class PortalFrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_each_reported_device_has_own_svg_icon(self):
        self.assertIn("function deviceIcon(type)", self.js)
        for type_ in (
            "xbox",
            "playstation",
            "chromecast",
            "firetv",
            "camera",
            "ac",
            "outlet",
            "echo",
            "unknown",
        ):
            self.assertIn(f"{type_}:", self.js)
        self.assertIn("deviceIcon(item.type)", self.js)
        self.assertIn(".reported-icon", self.css)

    def test_clicking_device_opens_its_interactions(self):
        self.assertIn('data-action="reported-toggle"', self.js)
        self.assertIn("aria-expanded", self.js)
        self.assertIn("function reportedPanel(device, item", self.js)
        # Controlável: controle do Fire dentro do painel do aparelho.
        self.assertIn('item.type === "firetv"', self.js)
        self.assertIn("fireControl(device, fireCommands)", self.js)
        # Não controlável: informação honesta, sem comando inventado.
        for text in (
            "fechado para comando local",
            "ainda sem comando nesta etapa",
            "simulado — nenhum comando real sai daqui",
            "Última confirmação",
            "Controle local",
        ):
            self.assertIn(text, self.js)
        # Painel aberto sobrevive ao redesenho periódico da tela.
        self.assertIn("openReported", self.js)

    def test_history_shows_five_with_expand_and_export(self):
        self.assertIn("const HISTORY_VISIBLE = 5;", self.js)
        self.assertIn("commands.slice(0, HISTORY_VISIBLE)", self.js)
        self.assertIn("Ver mais comandos", self.js)
        self.assertIn("Mostrar só os últimos cinco", self.js)
        self.assertIn("Exportar log completo", self.js)
        self.assertIn("/commands/export", self.js)
        self.assertIn("historyExpanded", self.js)
        self.assertIn("limit=${HISTORY_FETCH_LIMIT}", self.js)


class HistoryExportHttpTests(unittest.TestCase):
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
        self.service = GatewayService(config, self.db)
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(Application(config, self.service))
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        status, headers, data = self.request(
            "POST", "/api/login",
            {"username": "dono", "password": "senha-de-teste-123"},
        )
        self.assertEqual(status, 200)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = data["csrf_token"]
        owner = self.service.authenticate("dono", "senha-de-teste-123")
        self.owner_id = owner["id"]
        self.service.bind_device(self.owner_id, "vesta-abc123", "Vesta da sala")
        # Sete comandos registrados (broker desligado: falha honesta).
        for _ in range(7):
            self.service.create_command(self.owner_id, "vesta-abc123", "system.status")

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

    def test_history_limit_and_export_complete_log(self):
        status, _, data = self.request(
            "GET", "/api/devices/vesta-abc123/commands?limit=5",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(data["commands"]), 5)

        status, _, _ = self.request(
            "GET", "/api/devices/vesta-abc123/commands?limit=0",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(status, 422)
        status, _, _ = self.request(
            "GET", "/api/devices/vesta-abc123/commands?limit=abc",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(status, 422)

        status, headers, data = self.request(
            "GET", "/api/devices/vesta-abc123/commands/export",
            headers={"Cookie": self.cookie},
        )
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))
        self.assertIn("vesta-historico-vesta-abc123.json", headers["Content-Disposition"])
        self.assertEqual(data["command_count"], 7)
        self.assertEqual(len(data["commands"]), 7)

        status, _, _ = self.request(
            "GET", "/api/devices/vesta-abc123/commands/export"
        )
        self.assertEqual(status, 401)

    def test_export_never_leaks_house_address(self):
        # Mesmo com endereço gravado à mão no banco, a exportação re-limpa.
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE commands
                SET response_data_json = ?
                WHERE command_id = (SELECT command_id FROM commands LIMIT 1)
                """,
                (
                    json.dumps(
                        {
                            "wifi": {"ip": "192.0.2.99", "ssid": "REDE-DA-CASA"},
                            "mac": "aa:bb:cc:dd:ee:ff",
                            "hostname": "vesta.local",
                        }
                    ),
                ),
            )
        exported = self.service.export_commands(self.owner_id, "vesta-abc123")
        blob = json.dumps(exported)
        for forbidden in ("192.0.2.99", "REDE-DA-CASA", "aa:bb:cc", "vesta.local"):
            self.assertNotIn(forbidden, blob)


if __name__ == "__main__":
    unittest.main()
