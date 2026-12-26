import http.client
import json
import socket
import struct
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

from app.config import Config
from app.db import Database
from app.gateway import GatewayService
from app.mqtt_client import (
    MqttClient,
    decode_remaining_length,
    encode_remaining_length,
    encode_string,
    packet,
)
from app.security import hash_password
from app.server import Application, make_handler


def read_packet(conn):
    first = conn.recv(1)
    if not first:
        raise ConnectionError("cliente fechou")
    remaining_bytes = bytearray()
    while True:
        digit = conn.recv(1)[0]
        remaining_bytes.append(digit)
        if not digit & 0x80:
            break
    remaining, _ = decode_remaining_length(bytes(remaining_bytes))
    body = bytearray()
    while len(body) < remaining:
        chunk = conn.recv(remaining - len(body))
        if not chunk:
            raise ConnectionError("cliente fechou no meio do pacote")
        body.extend(chunk)
    return first[0] >> 4, first[0] & 0x0F, bytes(body)


class FakeBroker(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.published = []
        self.subscribed = []
        self.error = None

    def run(self):
        try:
            conn, _ = self.listener.accept()
            with conn:
                conn.settimeout(5)
                packet_type, _, _ = read_packet(conn)
                assert packet_type == 1  # CONNECT
                conn.sendall(packet(2, 0, b"\x00\x00"))  # CONNACK aceito

                packet_type, _, body = read_packet(conn)
                assert packet_type == 8  # SUBSCRIBE
                packet_id = struct.unpack("!H", body[:2])[0]
                pos = 2
                while pos < len(body):
                    topic_len = struct.unpack("!H", body[pos : pos + 2])[0]
                    pos += 2
                    self.subscribed.append(body[pos : pos + topic_len].decode())
                    pos += topic_len + 1
                conn.sendall(
                    packet(9, 0, struct.pack("!H", packet_id) + b"\x01\x01")
                )  # SUBACK QoS 1

                # Disponibilidade retida simulada chegando ao gateway.
                payload = b'{"online":true}'
                body = encode_string("vesta/vesta-abc123/availability") + struct.pack("!H", 77) + payload
                conn.sendall(packet(3, 0x03, body))  # PUBLISH QoS1 + retain
                packet_type, _, body = read_packet(conn)
                assert packet_type == 4  # PUBACK do gateway
                assert struct.unpack("!H", body[:2])[0] == 77

                packet_type, flags, body = read_packet(conn)
                assert packet_type == 3  # PUBLISH do gateway
                topic_len = struct.unpack("!H", body[:2])[0]
                topic = body[2 : 2 + topic_len].decode()
                packet_id = struct.unpack("!H", body[2 + topic_len : 4 + topic_len])[0]
                payload = body[4 + topic_len :]
                self.published.append((topic, flags, json.loads(payload)))
                conn.sendall(packet(4, 0, struct.pack("!H", packet_id)))
                time.sleep(0.2)
        except Exception as exc:  # pragma: no cover - detalhe aparece no teste
            self.error = exc
        finally:
            self.listener.close()


class MqttTests(unittest.TestCase):
    def test_remaining_length_round_trip(self):
        for value in (0, 127, 128, 16_383, 16_384, 2_097_151):
            encoded = encode_remaining_length(value)
            decoded, used = decode_remaining_length(encoded)
            self.assertEqual(decoded, value)
            self.assertEqual(used, len(encoded))

    def test_client_against_fake_broker(self):
        broker = FakeBroker()
        broker.start()
        received = []
        client = MqttClient(
            host="127.0.0.1",
            port=broker.port,
            username="vesta-gateway",
            password="senha-de-teste",
            client_id="vesta-gateway-test",
            subscriptions=["vesta/+/resp", "vesta/+/availability"],
            on_message=lambda topic, payload: received.append((topic, payload)),
        )
        client.start()
        try:
            deadline = time.time() + 5
            while not client.connected and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(client.connected)
            deadline = time.time() + 5
            while not received and time.time() < deadline:
                time.sleep(0.02)
            self.assertTrue(received)
            client.publish(
                "vesta/vesta-abc123/cmd",
                json.dumps({"version": 1, "command": "system.status"}).encode(),
                qos=1,
            )
            broker.join(timeout=5)
            self.assertIsNone(broker.error)
            self.assertEqual(broker.subscribed, ["vesta/+/resp", "vesta/+/availability"])
            self.assertEqual(received[0][0], "vesta/vesta-abc123/availability")
            topic, flags, payload = broker.published[0]
            self.assertEqual(topic, "vesta/vesta-abc123/cmd")
            self.assertEqual(flags & 0x01, 0, "comando nunca pode ser retido")
            self.assertEqual(payload["command"], "system.status")
        finally:
            client.stop()


class HttpTests(unittest.TestCase):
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
        service = GatewayService(config, self.db)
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

    def test_login_csrf_bind_and_auth_wall(self):
        status, _, _ = self.request("GET", "/api/devices")
        self.assertEqual(status, 401)

        status, headers, data = self.request(
            "POST",
            "/api/login",
            {"username": "dono", "password": "senha-de-teste-123"},
        )
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        csrf = data["csrf_token"]

        status, _, _ = self.request(
            "POST",
            "/api/devices",
            {"device_id": "vesta-abc123", "display_name": "Vesta da sala"},
            {"Cookie": cookie},
        )
        self.assertEqual(status, 403, "POST sem CSRF deve ser recusado")

        status, _, data = self.request(
            "POST",
            "/api/devices",
            {"device_id": "vesta-abc123", "display_name": "Vesta da sala"},
            {"Cookie": cookie, "X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 201)
        self.assertEqual(data["device"]["device_id"], "vesta-abc123")

        status, _, data = self.request(
            "GET", "/api/devices", headers={"Cookie": cookie}
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(data["devices"]), 1)


if __name__ == "__main__":
    unittest.main()
