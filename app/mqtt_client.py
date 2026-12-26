from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from typing import Callable

LOG = logging.getLogger("vesta_gateway.mqtt")

MessageCallback = Callable[[str, bytes], None]
ConnectionCallback = Callable[[bool], None]


def encode_remaining_length(length: int) -> bytes:
    if length < 0 or length > 268_435_455:
        raise ValueError("remaining length MQTT invalido")
    out = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length:
            digit |= 0x80
        out.append(digit)
        if not length:
            return bytes(out)


def decode_remaining_length(data: bytes, offset: int = 0) -> tuple[int, int] | None:
    multiplier = 1
    value = 0
    for index in range(4):
        pos = offset + index
        if pos >= len(data):
            return None
        digit = data[pos]
        value += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            return value, index + 1
        multiplier *= 128
    raise ValueError("remaining length MQTT malformado")


def encode_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > 65_535:
        raise ValueError("string MQTT longa demais")
    return struct.pack("!H", len(raw)) + raw


def packet(packet_type: int, flags: int, body: bytes) -> bytes:
    return bytes([(packet_type << 4) | flags]) + encode_remaining_length(len(body)) + body


class MqttError(RuntimeError):
    pass


class MqttClient:
    """Cliente MQTT 3.1.1 minimo, suficiente para o gateway.

    Suporta CONNECT autenticado, SUBSCRIBE, PUBLISH QoS 0/1 com PUBACK,
    PINGREQ/PINGRESP e reconexao com backoff. Nao e um cliente MQTT geral.
    """

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        client_id: str,
        subscriptions: list[str],
        on_message: MessageCallback,
        on_connection_change: ConnectionCallback | None = None,
        keepalive_seconds: int = 30,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.client_id = client_id
        self.subscriptions = subscriptions
        self.on_message = on_message
        self.on_connection_change = on_connection_change
        self.keepalive_seconds = keepalive_seconds

        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._connected = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_packet_id = 1
        self._pending_acks: dict[int, threading.Event] = {}
        self._last_send = 0.0

    @property
    def connected(self) -> bool:
        with self._state_lock:
            return self._connected

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run_forever, name="vesta-mqtt", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._close_socket()
        if self._thread:
            self._thread.join(timeout=3)

    def publish(self, topic: str, payload: bytes, qos: int = 1, timeout: float = 5.0) -> None:
        if qos not in (0, 1):
            raise ValueError("este cliente publica apenas QoS 0 ou 1")
        if not self.connected:
            raise MqttError("gateway desconectado do broker MQTT")

        packet_id = self._allocate_packet_id() if qos == 1 else 0
        body = encode_string(topic)
        ack_event = None
        if qos == 1:
            body += struct.pack("!H", packet_id)
            ack_event = threading.Event()
            with self._state_lock:
                self._pending_acks[packet_id] = ack_event
        body += payload

        try:
            self._send(packet(3, qos << 1, body))  # PUBLISH, retain=0 sempre
        except Exception:
            if ack_event is not None:
                with self._state_lock:
                    self._pending_acks.pop(packet_id, None)
            raise

        if ack_event is not None and not ack_event.wait(timeout):
            with self._state_lock:
                self._pending_acks.pop(packet_id, None)
            raise MqttError("timeout aguardando PUBACK do broker")

    def _allocate_packet_id(self) -> int:
        with self._state_lock:
            packet_id = self._next_packet_id
            self._next_packet_id = 1 if packet_id >= 65_535 else packet_id + 1
            return packet_id

    def _set_connected(self, value: bool) -> None:
        changed = False
        with self._state_lock:
            if self._connected != value:
                self._connected = value
                changed = True
            if not value:
                pending = list(self._pending_acks.values())
                self._pending_acks.clear()
            else:
                pending = []
        for event in pending:
            event.set()
        if changed and self.on_connection_change:
            try:
                self.on_connection_change(value)
            except Exception:
                LOG.exception("falha no callback de conexao MQTT")

    def _close_socket(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        self._set_connected(False)

    def _send(self, data: bytes) -> None:
        with self._send_lock:
            if self._sock is None:
                raise MqttError("socket MQTT fechado")
            self._sock.sendall(data)
            self._last_send = time.monotonic()

    def _run_forever(self) -> None:
        delay = 1.0
        while not self._stop.is_set():
            try:
                self._connect_once()
                delay = 1.0
                self._read_loop()
            except Exception as exc:
                if not self._stop.is_set():
                    LOG.warning("MQTT desconectado: %s", exc)
            finally:
                self._close_socket()
            if self._stop.wait(delay):
                break
            delay = min(delay * 2, 30.0)

    def _connect_once(self) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=10)
        sock.settimeout(1.0)
        self._sock = sock

        flags = 0x80 | 0x40  # username + password; clean_session=0
        variable = (
            encode_string("MQTT")
            + bytes([4, flags])
            + struct.pack("!H", self.keepalive_seconds)
        )
        payload = (
            encode_string(self.client_id)
            + encode_string(self.username)
            + encode_string(self.password)
        )
        self._send(packet(1, 0, variable + payload))

        packet_type, _flags, body = self._read_packet(deadline=time.monotonic() + 10)
        if packet_type != 2 or len(body) != 2:
            raise MqttError("resposta inesperada ao CONNECT MQTT")
        return_code = body[1]
        if return_code != 0:
            raise MqttError(f"broker recusou CONNECT MQTT, codigo {return_code}")

        self._set_connected(True)
        LOG.info("conectado ao broker MQTT interno %s:%s", self.host, self.port)
        self._subscribe()

    def _subscribe(self) -> None:
        packet_id = self._allocate_packet_id()
        body = struct.pack("!H", packet_id)
        for topic in self.subscriptions:
            body += encode_string(topic) + bytes([1])  # QoS 1
        self._send(packet(8, 0x02, body))

    def _read_loop(self) -> None:
        while not self._stop.is_set():
            try:
                packet_type, flags, body = self._read_packet(
                    deadline=time.monotonic() + 1.0
                )
            except TimeoutError:
                if time.monotonic() - self._last_send >= self.keepalive_seconds / 2:
                    self._send(packet(12, 0, b""))  # PINGREQ
                continue
            self._handle_packet(packet_type, flags, body)

    def _read_packet(self, deadline: float) -> tuple[int, int, bytes]:
        first = self._recv_exact(1, deadline)[0]
        remaining_bytes = bytearray()
        while True:
            digit = self._recv_exact(1, deadline)[0]
            remaining_bytes.append(digit)
            if not digit & 0x80:
                break
            if len(remaining_bytes) > 4:
                raise MqttError("remaining length MQTT malformado")
        decoded = decode_remaining_length(bytes(remaining_bytes))
        if decoded is None:
            raise MqttError("remaining length MQTT incompleto")
        remaining, _ = decoded
        if remaining > 1_048_576:
            raise MqttError("pacote MQTT grande demais")
        body = self._recv_exact(remaining, deadline) if remaining else b""
        return first >> 4, first & 0x0F, body

    def _recv_exact(self, length: int, deadline: float) -> bytes:
        chunks = bytearray()
        while len(chunks) < length:
            if self._stop.is_set():
                raise MqttError("cliente MQTT parado")
            if time.monotonic() > deadline:
                raise TimeoutError("timeout lendo pacote MQTT")
            if self._sock is None:
                raise MqttError("socket MQTT fechado")
            try:
                chunk = self._sock.recv(length - len(chunks))
            except socket.timeout:
                continue
            if not chunk:
                raise MqttError("broker fechou a conexao MQTT")
            chunks.extend(chunk)
        return bytes(chunks)

    def _handle_packet(self, packet_type: int, flags: int, body: bytes) -> None:
        if packet_type == 3:  # PUBLISH
            if len(body) < 2:
                raise MqttError("PUBLISH MQTT curto demais")
            topic_len = struct.unpack("!H", body[:2])[0]
            pos = 2 + topic_len
            if pos > len(body):
                raise MqttError("topico MQTT truncado")
            topic = body[2:pos].decode("utf-8", errors="strict")
            qos = (flags >> 1) & 0x03
            packet_id = None
            if qos:
                if pos + 2 > len(body):
                    raise MqttError("packet id MQTT truncado")
                packet_id = struct.unpack("!H", body[pos : pos + 2])[0]
                pos += 2
            payload = body[pos:]
            try:
                self.on_message(topic, payload)
            except Exception:
                LOG.exception("falha tratando mensagem MQTT em %s", topic)
            if qos == 1 and packet_id is not None:
                self._send(packet(4, 0, struct.pack("!H", packet_id)))  # PUBACK
            return

        if packet_type == 4:  # PUBACK
            if len(body) >= 2:
                packet_id = struct.unpack("!H", body[:2])[0]
                with self._state_lock:
                    event = self._pending_acks.pop(packet_id, None)
                if event:
                    event.set()
            return

        if packet_type == 9:  # SUBACK
            if len(body) >= 3 and any(code == 0x80 for code in body[2:]):
                LOG.error("broker recusou uma assinatura MQTT do gateway (ACL?)")
            return

        if packet_type == 13:  # PINGRESP
            return

        LOG.debug("pacote MQTT ignorado: tipo=%s", packet_type)
