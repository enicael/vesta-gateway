import unittest
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


class InstallGuideTests(unittest.TestCase):
    """Jornada de primeira instalação, primeira fatia (desenho 26/12/2026).

    Trava o que foi construído sem depender das seis decisões do dono:
    guia visual passo a passo, espera/chegada honesta e destino no sucesso,
    com os pontos de decisão marcados em vez de inventados.
    """

    @classmethod
    def setUpClass(cls):
        cls.html = (STATIC / "index.html").read_text(encoding="utf-8")
        cls.js = (STATIC / "app.js").read_text(encoding="utf-8")
        cls.css = (STATIC / "styles.css").read_text(encoding="utf-8")

    def test_guide_steps_in_client_language(self):
        for trecho in (
            "Instalar sua Vesta",
            "manter conectado",
            "Passo 1 de 2",
            "Passo 2 de 2",
            "Conectar minha Vesta",
            "não vai para o servidor",
            "nunca fecha fingindo sucesso",
            "anel azul fixo",
        ):
            self.assertIn(trecho, self.html)

    def test_no_technical_fields_in_guide(self):
        # O guia do cliente não pode pedir broker/MQTT/identificador técnico.
        guia = self.html.split('id="install-title"', 1)[1].split("diagram-card", 1)[0]
        for proibido in ("broker", "MQTT", "192.168.4.1", "dBm"):
            self.assertNotIn(proibido, guia)

    def test_waiting_and_arrival_states_are_honest(self):
        self.assertIn("Esperando sua Vesta", self.html)
        self.assertIn("Sua Vesta chegou", self.js)
        self.assertIn("updateArrival", self.js)
        # Chegada só com online reportado; sem unidade continua esperando.
        self.assertIn("active.online === true", self.js)

    def test_destination_without_invented_domain_or_qr(self):
        self.assertIn('id="portal-address"', self.html)
        # Endereço mostrado é o atual da tela, não um domínio inventado.
        self.assertIn("window.location.origin", self.js)
        # QR e endereço final ficam marcados como decisão pendente.
        self.assertIn('data-decision="1"', self.html)
        self.assertIn('data-decision="5"', self.html)
        self.assertIn("DECISÃO PENDENTE", self.html)

    def test_ring_reading_legend(self):
        for trecho in ("Pulsando = esperando você", "Azul fixo = conectada",
                       "Vermelho = algo deu errado"):
            self.assertIn(trecho, self.html)
        self.assertIn("ring-pulse", self.css)
        self.assertIn("prefers-reduced-motion", self.css)

    def test_login_separates_passwords_without_inventing_account(self):
        self.assertIn("não é a senha do Wi-Fi", self.html)
        self.assertIn("cadastro de conta do cliente ainda está em desenho", self.html)


if __name__ == "__main__":
    unittest.main()
