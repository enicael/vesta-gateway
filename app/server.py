from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .config import Config
from .db import Database
from .gateway import GatewayError, GatewayService, public_api_presentation
from .mqtt_client import MqttClient
from .security import SessionSigner

LOG = logging.getLogger("vesta_gateway.http")
STATIC_DIR = Path(__file__).with_name("static")
MAX_BODY_BYTES = 16_384
SESSION_COOKIE = "vesta_session"


class Application:
    def __init__(self, config: Config, service: GatewayService):
        self.config = config
        self.service = service
        self.sessions = SessionSigner(config.session_secret, config.session_ttl_seconds)
        self._login_attempts: dict[str, deque[float]] = defaultdict(deque)
        self._login_lock = threading.Lock()

    def login_allowed(self, key: str) -> bool:
        now = time.monotonic()
        with self._login_lock:
            attempts = self._login_attempts[key]
            while attempts and attempts[0] < now - 300:
                attempts.popleft()
            return len(attempts) < 10

    def record_login_failure(self, key: str) -> None:
        with self._login_lock:
            self._login_attempts[key].append(time.monotonic())


def make_handler(app: Application):
    class Handler(BaseHTTPRequestHandler):
        server_version = "VestaGateway/0.1"

        def log_message(self, format: str, *args) -> None:
            LOG.info("%s - %s", self.client_address[0], format % args)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def _dispatch(self, method: str) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                if method == "GET" and path in {"/", "/index.html"}:
                    self._send_static("index.html", "text/html; charset=utf-8")
                    return
                if method == "GET" and path == "/static/app.js":
                    self._send_static("app.js", "text/javascript; charset=utf-8")
                    return
                if method == "GET" and path == "/static/styles.css":
                    self._send_static("styles.css", "text/css; charset=utf-8")
                    return
                if method == "GET" and path == "/healthz":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "vesta-gateway",
                            "mqtt_connected": app.service.mqtt_connected,
                        },
                    )
                    return
                if path.startswith("/api/"):
                    self._api(method, path, parse_qs(parsed.query))
                    return
                if path in {"/v1", "/v1/"} or path.startswith("/v1/"):
                    self._v1(method, path, parse_qs(parsed.query))
                    return
                self._send_error_json(404, "not_found", "rota nao encontrada")
            except GatewayError as exc:
                self._send_error_json(exc.status, exc.code, exc.message)
            except BrokenPipeError:
                pass
            except Exception:
                LOG.exception("erro interno atendendo %s %s", method, path)
                self._send_error_json(500, "internal_error", "erro interno do gateway")

        def _api(self, method: str, path: str, query: dict | None = None) -> None:
            query = query or {}
            if method == "POST" and path == "/api/login":
                self._login()
                return

            session_token, session = self._require_session()
            if method == "GET" and path == "/api/me":
                self._send_json(
                    200,
                    {
                        "username": session["username"],
                        "csrf_token": app.sessions.csrf_token(session_token),
                        "mqtt_connected": app.service.mqtt_connected,
                    },
                )
                return

            if method == "POST":
                self._require_csrf(session_token)

            owner_id = int(session["uid"])
            if method == "POST" and path == "/api/logout":
                self._read_json_body(required=False)
                self._send_json(
                    200,
                    {"ok": True},
                    extra_headers=[("Set-Cookie", self._cookie("", max_age=0))],
                )
                return
            if method == "GET" and path == "/api/devices":
                self._send_json(200, {"devices": app.service.list_devices(owner_id)})
                return
            if method == "POST" and path == "/api/devices":
                body = self._read_json_body()
                device = app.service.bind_device(
                    owner_id,
                    str(body.get("device_id", "")),
                    str(body.get("display_name", "")),
                )
                self._send_json(201, {"device": device})
                return

            match = re.fullmatch(
                r"/api/devices/(vesta-[0-9a-f]{6})/commands/export", path
            )
            if method == "GET" and match:
                device_id = match.group(1)
                self._send_json(
                    200,
                    app.service.export_commands(owner_id, device_id),
                    extra_headers=[
                        (
                            "Content-Disposition",
                            f'attachment; filename="vesta-historico-{device_id}.json"',
                        )
                    ],
                )
                return

            match = re.fullmatch(r"/api/devices/(vesta-[0-9a-f]{6})/(revoke|commands)", path)
            if match:
                device_id, action = match.groups()
                if method == "POST" and action == "revoke":
                    self._read_json_body(required=False)
                    self._send_json(
                        200, {"device": app.service.revoke_device(owner_id, device_id)}
                    )
                    return
                if method == "GET" and action == "commands":
                    raw_limit = (query.get("limit") or ["30"])[0]
                    try:
                        limit = int(raw_limit)
                    except (TypeError, ValueError):
                        raise GatewayError(
                            422, "invalid_limit", "limite do historico invalido"
                        )
                    if not (1 <= limit <= 100):
                        raise GatewayError(
                            422, "invalid_limit", "limite do historico invalido"
                        )
                    self._send_json(
                        200,
                        {
                            "commands": app.service.list_commands(
                                owner_id, device_id, limit
                            )
                        },
                    )
                    return
                if method == "POST" and action == "commands":
                    body = self._read_json_body()
                    # Corpo fechado: comando, alvo fechado, ação tipada,
                    # aplicativo tipado e mídia tipada. Campo extra
                    # (params, payload, shell, URL, endereço) é recusado,
                    # nunca repassado.
                    if set(body) - {"command", "target", "action", "app", "media"}:
                        raise GatewayError(
                            422,
                            "unknown_field",
                            "campo fora do corpo fechado do comando",
                        )
                    target = body.get("target")
                    command = app.service.create_command(
                        owner_id,
                        device_id,
                        str(body.get("command", "")),
                        target,
                        body.get("action"),
                        body.get("app"),
                        body.get("media"),
                    )
                    status = 202 if command["status"] not in {
                        "success",
                        "unverified",
                        "failed",
                        "timeout",
                        "rejected",
                        "duplicate",
                    } else 200
                    self._send_json(status, {"command": command})
                    return

            match = re.fullmatch(
                r"/api/devices/(vesta-[0-9a-f]{6})/media-library", path
            )
            if match:
                device_id = match.group(1)
                if method == "GET":
                    self._send_json(
                        200, app.service.list_media_library(owner_id, device_id)
                    )
                    return
                if method == "POST":
                    body = self._read_json_body()
                    if set(body) - {"title", "source_url"}:
                        raise GatewayError(
                            422, "unknown_field",
                            "campo fora do corpo fechado da biblioteca",
                        )
                    item = app.service.add_media_library_item(
                        owner_id, device_id, body.get("title"), body.get("source_url")
                    )
                    self._send_json(201, {"item": item})
                    return
            match = re.fullmatch(
                r"/api/devices/(vesta-[0-9a-f]{6})/media-library/([0-9]+)/remove",
                path,
            )
            if method == "POST" and match:
                self._read_json_body(required=False)
                self._send_json(
                    200,
                    app.service.remove_media_library_item(
                        owner_id, match.group(1), match.group(2)
                    ),
                )
                return

            match = re.fullmatch(r"/api/commands/([A-Za-z0-9._:-]+)", path)
            if method == "GET" and match:
                self._send_json(
                    200, {"command": app.service.get_command(owner_id, match.group(1))}
                )
                return

            # Frente 2: vínculo do Muse pelo portal. Gerar código e
            # revogar são decisões do dono logado, com CSRF como o resto.
            if method == "GET" and path == "/api/muse/credentials":
                self._send_json(200, app.service.list_credentials(owner_id))
                return
            if method == "POST" and path == "/api/muse/link-codes":
                body = self._read_json_body()
                if set(body) - {"device_id", "label", "preset", "commands", "targets"}:
                    raise GatewayError(
                        422, "unknown_field", "campo fora do corpo fechado do vinculo"
                    )
                link = app.service.create_link_code(
                    owner_id,
                    str(body.get("device_id", "")),
                    str(body.get("label", "")),
                    body.get("preset"),
                    body.get("commands"),
                    body.get("targets"),
                )
                self._send_json(201, {"link_code": link})
                return
            match = re.fullmatch(r"/api/muse/credentials/(cred_[0-9a-f]{12})/revoke", path)
            if method == "POST" and match:
                self._read_json_body(required=False)
                credential = app.service.revoke_credential(owner_id, match.group(1))
                self._send_json(200, {"credential": credential})
                return

            self._send_error_json(404, "not_found", "rota da API nao encontrada")

        def _v1(self, method: str, path: str, query: dict) -> None:
            """API autenticada do Muse: comando direto, sem navegador.

            Autenticação por credencial própria da casa e do usuário
            (Authorization: Bearer), escopo fechado, mesmo envelope e
            mesma resposta honesta do portal. Nada de proxy genérico.
            """
            # Apresentação pública da API: endereço estável, sem
            # autenticação e sem nenhum dado de casa, para qualquer
            # Muse aprender onde a API mora e como comandar. Quem
            # pede texto recebe o documento; o padrão é o JSON completo.
            if method == "GET" and path in {"/v1", "/v1/"}:
                presentation = public_api_presentation()
                accept = self.headers.get("Accept", "")
                if "text/markdown" in accept or "text/plain" in accept:
                    self._send_text(200, presentation["document"])
                else:
                    self._send_json(200, presentation)
                return
            if method == "POST" and path == "/v1/link":
                key = f"link:{self.client_address[0]}"
                if not app.login_allowed(key):
                    self._send_error_json(
                        429, "too_many_attempts", "muitas tentativas; aguarde alguns minutos"
                    )
                    return
                body = self._read_json_body()
                if set(body) - {"code"}:
                    raise GatewayError(
                        422, "unknown_field", "campo fora do corpo fechado do vinculo"
                    )
                try:
                    exchanged = app.service.exchange_link_code(body.get("code"))
                except GatewayError:
                    app.record_login_failure(key)
                    raise
                self._send_json(201, exchanged)
                return

            credential = self._require_credential()
            if method == "GET" and path == "/v1/discovery":
                self._send_json(200, app.service.api_discovery(credential))
                return
            if method == "GET" and path == "/v1/me":
                self._send_json(
                    200,
                    {
                        "credential_id": credential["credential_id"],
                        "label": credential["label"],
                        "home": credential["device_id"],
                        "scope": credential["scope"],
                    },
                )
                return
            if method == "GET" and path == "/v1/homes":
                home = app.service.api_home(credential, credential["device_id"])
                self._send_json(200, {"homes": [home]})
                return
            match = re.fullmatch(r"/v1/homes/(vesta-[0-9a-f]{6})/devices", path)
            if method == "GET" and match:
                self._send_json(
                    200, app.service.api_home(credential, match.group(1))
                )
                return
            match = re.fullmatch(
                r"/v1/homes/(vesta-[0-9a-f]{6})/media-library", path
            )
            if method == "GET" and match:
                self._send_json(
                    200, app.service.api_media_library(credential, match.group(1))
                )
                return
            match = re.fullmatch(r"/v1/homes/(vesta-[0-9a-f]{6})/commands", path)
            if method == "POST" and match:
                body = self._read_json_body()
                if set(body) - {
                    "command",
                    "target",
                    "action",
                    "app",
                    "media",
                    "idempotency_key",
                }:
                    raise GatewayError(
                        422,
                        "unknown_field",
                        "campo fora do corpo fechado do comando",
                    )
                command = app.service.api_create_command(
                    credential,
                    match.group(1),
                    str(body.get("command", "")),
                    body.get("target"),
                    body.get("action"),
                    body.get("app"),
                    body.get("media"),
                    body.get("idempotency_key"),
                )
                wait = self._wait_seconds(query)
                if wait > 0 and command["status"] not in {
                    "success",
                    "unverified",
                    "failed",
                    "timeout",
                    "rejected",
                    "duplicate",
                }:
                    command = app.service.wait_command(
                        credential, command["command_id"], wait
                    )
                status = 202 if command["outcome"] == "pending" else 200
                self._send_json(status, {"command": command})
                return
            match = re.fullmatch(r"/v1/commands/([A-Za-z0-9._:-]+)", path)
            if method == "GET" and match:
                wait = self._wait_seconds(query)
                if wait > 0:
                    command = app.service.wait_command(
                        credential, match.group(1), wait
                    )
                else:
                    command = app.service.api_get_command(credential, match.group(1))
                self._send_json(200, {"command": command})
                return
            self._send_error_json(404, "not_found", "rota da API nao encontrada")

        def _wait_seconds(self, query: dict) -> float:
            raw = (query.get("wait") or [None])[0]
            if raw is None:
                return 0.0
            try:
                wait = float(raw)
            except (TypeError, ValueError):
                raise GatewayError(422, "invalid_wait", "espera invalida")
            if not (0 <= wait <= 20):
                raise GatewayError(
                    422, "invalid_wait", "espera deve ficar entre 0 e 20 segundos"
                )
            return wait

        def _require_credential(self) -> dict:
            header = self.headers.get("Authorization", "")
            token = header[7:].strip() if header.lower().startswith("bearer ") else ""
            key = f"api:{self.client_address[0]}"
            if not app.login_allowed(key):
                raise GatewayError(
                    429, "too_many_attempts", "muitas tentativas; aguarde alguns minutos"
                )
            try:
                return app.service.authenticate_credential(token)
            except GatewayError as exc:
                if exc.code == "invalid_credential":
                    app.record_login_failure(key)
                raise

        def _login(self) -> None:
            body = self._read_json_body()
            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            key = f"{self.client_address[0]}:{username.lower()}"
            if not app.login_allowed(key):
                self._send_error_json(
                    429, "too_many_attempts", "muitas tentativas; aguarde alguns minutos"
                )
                return
            user = app.service.authenticate(username, password)
            if user is None:
                app.record_login_failure(key)
                self._send_error_json(401, "invalid_credentials", "usuario ou senha invalidos")
                return
            token = app.sessions.create(user["id"], user["username"])
            self._send_json(
                200,
                {
                    "username": user["username"],
                    "csrf_token": app.sessions.csrf_token(token),
                    "mqtt_connected": app.service.mqtt_connected,
                },
                extra_headers=[
                    ("Set-Cookie", self._cookie(token, max_age=app.config.session_ttl_seconds))
                ],
            )

        def _cookie(self, value: str, max_age: int) -> str:
            parts = [
                f"{SESSION_COOKIE}={value}",
                "Path=/",
                f"Max-Age={max_age}",
                "HttpOnly",
                "SameSite=Lax",
            ]
            if app.config.cookie_secure:
                parts.append("Secure")
            return "; ".join(parts)

        def _require_session(self) -> tuple[str, dict]:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            morsel = cookie.get(SESSION_COOKIE)
            token = morsel.value if morsel else ""
            session = app.sessions.verify(token) if token else None
            if session is None:
                raise GatewayError(401, "unauthorized", "login necessario")
            return token, session

        def _require_csrf(self, session_token: str) -> None:
            supplied = self.headers.get("X-CSRF-Token", "")
            if not app.sessions.verify_csrf(session_token, supplied):
                raise GatewayError(403, "invalid_csrf", "token CSRF invalido")

        def _read_json_body(self, required: bool = True) -> dict:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError:
                raise GatewayError(400, "invalid_body", "Content-Length invalido")
            if length < 0 or length > MAX_BODY_BYTES:
                raise GatewayError(413, "body_too_large", "corpo da requisicao grande demais")
            raw = self.rfile.read(length) if length else b""
            if not raw:
                if required:
                    raise GatewayError(400, "invalid_json", "JSON obrigatorio")
                return {}
            content_type = self.headers.get("Content-Type", "")
            if "application/json" not in content_type:
                raise GatewayError(415, "unsupported_media_type", "use application/json")
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise GatewayError(400, "invalid_json", "JSON invalido")
            if not isinstance(body, dict):
                raise GatewayError(400, "invalid_json", "o corpo deve ser um objeto JSON")
            return body

        def _send_static(self, filename: str, content_type: str) -> None:
            path = STATIC_DIR / filename
            data = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self._common_headers(content_type, len(data))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)

        def _send_text(self, status: int, text: str) -> None:
            data = text.encode("utf-8")
            self.send_response(status)
            self._common_headers("text/markdown; charset=utf-8", len(data))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(
            self,
            status: int,
            payload: dict,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
            self.send_response(status)
            self._common_headers("application/json; charset=utf-8", len(data))
            self.send_header("Cache-Control", "no-store")
            for name, value in extra_headers or []:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _send_error_json(self, status: int, code: str, message: str) -> None:
            self._send_json(status, {"error": code, "message": message})

        def _common_headers(self, content_type: str, length: int) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'",
            )

    return Handler


def build_application(config: Config) -> tuple[Application, MqttClient | None, Database]:
    db = Database(config.database_path)
    service = GatewayService(config, db)
    mqtt_client = None
    if config.mqtt_enabled:
        mqtt_client = MqttClient(
            host=config.mqtt_host,
            port=config.mqtt_port,
            username=config.mqtt_username,
            password=config.mqtt_password,
            client_id=config.mqtt_client_id,
            subscriptions=["vesta/+/resp", "vesta/+/availability"],
            on_message=service.handle_mqtt_message,
        )
        service.set_publisher(mqtt_client)
    return Application(config, service), mqtt_client, db


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = Config.from_env()
    app, mqtt_client, _db = build_application(config)

    stop_event = threading.Event()

    def sweeper() -> None:
        while not stop_event.wait(5):
            try:
                app.service.expire_stale_commands()
            except Exception:
                LOG.exception("falha expirando comandos antigos")

    threading.Thread(target=sweeper, name="vesta-command-sweeper", daemon=True).start()
    if mqtt_client:
        mqtt_client.start()

    server = ThreadingHTTPServer((config.host, config.port), make_handler(app))
    LOG.info("vesta-gateway ouvindo em %s:%s", config.host, config.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()
        if mqtt_client:
            mqtt_client.stop()


if __name__ == "__main__":
    main()
