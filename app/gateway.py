from __future__ import annotations

import json
import logging
import re
import secrets
import time
import unicodedata
from typing import Any, Protocol

from .config import Config
from .db import Database
from .security import verify_password

LOG = logging.getLogger("vesta_gateway.service")

PROTOCOL_VERSION = 1
DEVICE_ID_RE = re.compile(r"^vesta-[0-9a-f]{6}$")
ALLOWED_COMMANDS = {
    "system.status",
    "device.discover",
    "device.presence",
    "device.wake",
    "device.power.on",
    "device.app.open",
    "device.media",
    "device.power.off",
    "firmware.update",
}
IMPLEMENTED_COMMANDS = {
    "system.status",
    "device.discover",
    "device.presence",
    "device.wake",
    "device.power.on",
    "device.app.open",
    "device.media",
}
# Alvos fechados por comando: nenhum parâmetro de fora vira endereço, porta
# ou payload livre. Os alvos de descoberta/presença são os que o firmware
# Etapa 3 (0.3.0-stage3) espera no envelope; na Etapa 4 (0.4.0-stage4) o
# alvo de ação é o Fire TV Stick, resolvido dentro da casa. Acordar o
# Xbox Series S entra no mesmo comando fechado, só com o alvo canônico
# xbox-series-s e só a ação wake (ver TARGET_ACTIONS): nome amigável,
# endereço ou Live ID de fora nunca viram alvo.
COMMAND_TARGETS = {
    "system.status": {"self"},
    "device.discover": {"lan"},
    "device.presence": {"all", "tomada-simulada", "echo-dot"},
    "device.wake": {"fire-tv-stick", "xbox-series-s"},
    "device.power.on": {"fire-tv-stick", "xbox-series-s"},
    "device.app.open": {"fire-tv-stick"},
    # Etapa 6: o Chromecast da sala, resolvido dentro da casa. O gateway
    # só envia este valor canônico; nome amigável, endereço ou porta de
    # fora nunca viram alvo.
    "device.media": {"sala-de-estar"},
}
DEFAULT_TARGETS = {
    "system.status": "self",
    "device.discover": "lan",
    "device.presence": "all",
    "device.wake": "fire-tv-stick",
    "device.power.on": "fire-tv-stick",
    "device.app.open": "fire-tv-stick",
    "device.media": "sala-de-estar",
}
# Ações fechadas da Etapa 4, passadas de forma tipada em params.action.
# É a mesma tabela fixa do firmware: acordar e navegar. Nada de shell,
# tecla arbitrária ou texto livre. ok/confirm são apelidos de select e
# são normalizados antes de publicar. device.power.on é só acordar;
# navegação vai por device.wake com a ação tipada.
FIRE_TV_ACTIONS = {
    "wake",
    "up",
    "down",
    "left",
    "right",
    "select",
    "back",
    "home",
}
ACTION_ALIASES = {"ok": "select", "confirm": "select"}
# Acordar o Xbox Series S: só wake, sem navegação. O firmware confere o
# estado primeiro — já ligado é sucesso imediato; dormindo, só sucesso
# com o Xbox confirmando que ligou. Sem Live ID local aprendido ou em
# Economia de Energia, volta unverified com motivo próprio, nunca
# sucesso. O Live ID fica só na Vesta: não sai do gateway nem entra nele.
XBOX_ACTIONS = {
    "wake",
}
# Ações fechadas da Etapa 6 (0.6.0-stage6), passadas de forma tipada em
# params.action: tocar e parar no Chromecast. A ação é obrigatória —
# sem padrão escondido, o comando não sai. Nada de URL, endereço ou
# mídia livre: a mídia é a da tabela fixa abaixo, só com play.
MEDIA_ACTIONS = {
    "play",
    "stop",
}
MEDIA_ITEMS = {
    "demo-video",
    "demo-short",
    "demo-audio",
}
MEDIA_COMMANDS = {"device.media"}
COMMAND_ACTIONS = {
    "device.wake": FIRE_TV_ACTIONS,
    "device.power.on": {"wake"},
    "device.media": MEDIA_ACTIONS,
}
# A ação permitida depende do alvo: navegar é só do Fire TV Stick; no
# Xbox, device.wake e device.power.on só acordam. Sem esta tabela, uma
# tecla de navegação passaria para o Xbox pelo comando compartilhado.
TARGET_ACTIONS = {
    ("device.wake", "fire-tv-stick"): FIRE_TV_ACTIONS,
    ("device.wake", "xbox-series-s"): XBOX_ACTIONS,
    ("device.power.on", "fire-tv-stick"): {"wake"},
    ("device.power.on", "xbox-series-s"): XBOX_ACTIONS,
    ("device.media", "sala-de-estar"): MEDIA_ACTIONS,
}
DEFAULT_ACTIONS = {
    "device.wake": "wake",
    "device.power.on": "wake",
}
# Comandos em que params.action é obrigatória no firmware.
REQUIRED_ACTION_COMMANDS = {"device.media"}
# Aplicativos fechados da Etapa 5 (0.5.0-stage5), passados de forma
# tipada em params.app. É a mesma tabela fixa do firmware: o gateway só
# envia o valor canônico, nunca nome livre, pacote ou apelido. Echo Dot
# continua bloqueado, sem tentativa: o único alvo é o Fire TV Stick.
FIRE_TV_APPS = {
    "prime-video",
    "paramount",
}
APP_COMMANDS = {"device.app.open"}
DEVICE_ACTION_COMMANDS = set(COMMAND_ACTIONS) | APP_COMMANDS
# Motivos conhecidos de ação em aparelho. Fora desta lista, o motivo da
# resposta não persiste: texto livre do aparelho/rede não vira registro
# no servidor (poderia carregar endereço ou nome da rede da casa).
KNOWN_DEVICE_ACTION_REASONS = {
    "adb_authorization_required",
    "adb_not_authorized",
    "adb_connect_failed",
    "adb_connection_failed",
    "adb_timeout",
    "device_not_found",
    "device_unreachable",
    "state_not_confirmed",
    "wake_not_confirmed",
    "app_open_not_confirmed",
    "playback_not_confirmed",
    "media_not_confirmed",
    "stop_not_confirmed",
    "player_not_confirmed",
    "cast_connect_failed",
    "cast_connection_failed",
    "cast_timeout",
    "cast_not_found",
    "cast_unreachable",
    "xbox_live_id_not_learned",
    "xbox_wake_not_confirmed",
    "duplicate_after_ambiguous_interruption",
    "device_offline",
    "broker_unavailable",
    "gateway_no_final_response",
    "publish_ack_not_confirmed",
    "reason_redacted",
}
# Presença é reconfirmação rápida; descoberta e ação em aparelho têm teto
# próprio no firmware, sempre menor que o timeout do envelope.
COMMAND_TIMEOUTS_MS = {
    "device.discover": 10_000,
    "device.presence": 6_000,
    "device.wake": 15_000,
    "device.power.on": 15_000,
    "device.app.open": 15_000,
    "device.media": 15_000,
}
# Validade curta, sempre abaixo do teto de 300 s que o firmware rejeita.
MAX_COMMAND_TTL_SECONDS = 120
MAX_REPORTED_DEVICES = 32
RESPONSE_STATES = {
    "received",
    "processing",
    "success",
    "unverified",
    "failed",
    "timeout",
    "rejected",
    "duplicate",
}
FINAL_STATES = {
    "success",
    "unverified",
    "failed",
    "timeout",
    "rejected",
    "duplicate",
}
# O firmware atual inclui wifi.ip em system.status. A regra do produto e que
# enderecamento da casa nao vira mapa no servidor/frontend, entao o gateway
# remove esses campos antes de persistir ou devolver qualquer resposta.
REDACTED_KEYS = {
    "ip",
    "ip_address",
    "ipv4",
    "ipv6",
    "mac",
    "mac_address",
    "bssid",
    "ssid",
    "hostname",
    "host",
    "address",
    "endereco",
    "password",
    "passwd",
    "token",
    "secret",
    "mqtt_uri",
    "uri",
    # O Live ID do Xbox é aprendido e guardado só dentro da casa; se um
    # dia vier numa resposta, morre aqui como endereço da casa.
    "live_id",
    "liveid",
    "xbox_live_id",
}
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")

# Tipos fechados do mapa da casa. Alias do firmware/rede caem no tipo do
# mapa; o que não classifica com segurança vira "unknown", nunca chute.
#
# Contrato real do firmware (main/vesta_discovery.c, Etapa 3): a placa NÃO
# manda o tipo específico do aparelho. Ela manda uma categoria genérica em
# "type" — "console" (Xbox ou PlayStation), "media_player" (Chromecast ou
# Fire TV), "smart_speaker" (Echo Dot), "smart_plug"/"smart_switch"
# (simulados) e "camera" — e o nome em "name". O mapa antigo do gateway
# esperava o tipo específico ("xbox", "fire_tv"...), então quase tudo caía
# em "unknown" e a tela mostrava "Aparelho desconhecido" mesmo com a placa
# sabendo o que achou. Só o interruptor simulado acertava, porque
# "smart_switch" já estava no mapa. A classificação abaixo alinha o
# gateway ao contrato da placa sem abrir brecha: continua allowlist, e
# nenhum campo novo (endereço, rede, hostname) entra para classificar.
REPORTED_TYPE_ALIASES = {
    "xbox": "xbox",
    "xbox_series": "xbox",
    "xbox_series_s": "xbox",
    "playstation": "playstation",
    "play_station": "playstation",
    "ps4": "playstation",
    "ps5": "playstation",
    "chromecast": "chromecast",
    "google_cast": "chromecast",
    "firetv": "firetv",
    "fire_tv": "firetv",
    "fire_tv_stick": "firetv",
    "camera": "camera",
    "ip_camera": "camera",
    "wifi_camera": "camera",
    "camera_wifi": "camera",
    "ac": "ac",
    "air_conditioner": "ac",
    "ar_condicionado": "ac",
    "outlet": "outlet",
    "smart_outlet": "outlet",
    "switch": "outlet",
    "smart_plug": "outlet",
    "smart_switch": "outlet",
    "tomada": "outlet",
    "interruptor": "outlet",
    "echo": "echo",
    "echo_dot": "echo",
    "smart_speaker": "echo",
    "alexa": "echo",
    "unknown": "unknown",
}
# Categorias genéricas do firmware que cobrem dois tipos do mapa. A
# desambiguação usa só o nome que a placa já reporta (ver
# _classify_reported_type); nome que não desambigua continua "unknown".
REPORTED_GENERIC_TYPES = {"console", "media_player"}
REPORTED_TYPE_LABELS = {
    "xbox": "Xbox",
    "playstation": "PlayStation",
    "chromecast": "Chromecast",
    "firetv": "Fire TV",
    "camera": "Câmera Wi-Fi",
    "ac": "Ar-condicionado Wi-Fi",
    "outlet": "Tomada / interruptor",
    "echo": "Echo Dot",
    "unknown": "Aparelho desconhecido",
}
REPORTED_STATES = {
    "present": "present",
    "presente": "present",
    "online": "present",
    "available": "present",
    # Valores reais do firmware (state_to_str): standby é aparelho
    # presente em repouso; expired é presença vencida; simulado e fechado
    # têm estado próprio, nunca fingem presença de verdade.
    "standby": "present",
    "absent": "absent",
    "ausente": "absent",
    "offline": "absent",
    "expired": "absent",
    "unknown": "unknown",
    "desconhecido": "unknown",
    "closed": "closed",
    "fechado": "closed",
    "closed_for_local_command": "closed",
    "simulated": "simulated",
    "simulado": "simulated",
}
REPORTED_CONFIDENCE = {
    "confirmed": "confirmed",
    "confirmado": "confirmed",
    "high": "confirmed",
    "probable": "probable",
    "provavel": "probable",
    "provável": "probable",
    "medium": "probable",
    "low": "probable",
    # Valores reais do firmware (confidence_to_str).
    "simulated": "simulated",
    "simulado": "simulated",
    "none": "unknown",
    "unknown": "unknown",
    "desconhecido": "unknown",
}
REPORTED_LOCAL_CONTROL = {
    "closed": "closed",
    "fechado": "closed",
    "closed_for_local_command": "closed",
    "open": "open",
    "available": "open",
    "allowed": "open",
    "simulated": "simulated",
    "simulado": "simulated",
    "unknown": "unknown",
    "desconhecido": "unknown",
}


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class Publisher(Protocol):
    @property
    def connected(self) -> bool: ...

    def publish(self, topic: str, payload: bytes, qos: int = 1) -> None: ...


def now_epoch() -> int:
    return int(time.time())


def sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): sanitize(item)
            for key, item in value.items()
            if str(key).lower() not in REDACTED_KEYS
        }
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, str):
        # Defesa em profundidade: endereço da casa não persiste nem dentro
        # de um campo de texto qualquer da resposta.
        value = IPV4_RE.sub("[endereço removido]", value)
        value = MAC_RE.sub("[endereço removido]", value)
        return value
    return value


def _clean_reported_name(raw: Any, device_type: str) -> str:
    name = str(raw or "").strip()
    name = "".join(ch for ch in name if ch.isprintable())
    name = IPV4_RE.sub("", name)
    name = MAC_RE.sub("", name)
    name = " ".join(name.split()).strip(" -_·|")
    if not name:
        return REPORTED_TYPE_LABELS[device_type]
    return name[:80]


def _fold_name(raw: Any) -> str:
    """Nome dobrado para comparar: minúsculas, sem acento, separadores em espaço."""
    text = unicodedata.normalize("NFKD", str(raw or ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return " ".join(text.lower().replace("-", " ").replace("_", " ").split())


def _type_from_name(name: str) -> str | None:
    """Tipo do mapa a partir de nome inequívoco que a placa já reporta.

    Só nomes que identificam o aparelho sem chute. Nome de cômodo ou
    apelido ("Sala de estar") não classifica nada sozinho.
    """
    if "fire tv" in name or "firetv" in name:
        return "firetv"
    if "chromecast" in name or "google cast" in name:
        return "chromecast"
    if "xbox" in name:
        return "xbox"
    if "playstation" in name or name in {"ps4", "ps5"} or " ps4" in name or " ps5" in name:
        return "playstation"
    if "echo" in name or "alexa" in name:
        return "echo"
    if "tomada" in name or "interruptor" in name:
        return "outlet"
    if "camera" in name:
        return "camera"
    if "ar condicionado" in name:
        return "ac"
    return None


def _classify_reported_type(raw_type: str, raw_name: Any) -> str:
    """Tipo do mapa da casa para um aparelho reportado pela placa.

    Ordem: alias específico conhecido; categoria genérica do firmware
    desambiguada pelo nome; lista antiga já gravada com tipo perdido
    ("unknown") recuperada só quando o nome é inequívoco.

    "media_player" com nome que não é Fire TV nem Chromecast é o
    Chromecast com nome amigável: no firmware, só o Chromecast troca o
    nome padrão pelo nome amigável da rede (fn= do mDNS); o Fire TV é
    sempre reportado como "Fire TV Stick". "console" sem nome de Xbox
    nem PlayStation continua "unknown": ali não há como saber sem chute.
    """
    if raw_type in REPORTED_TYPE_ALIASES and raw_type != "unknown":
        return REPORTED_TYPE_ALIASES[raw_type]
    name = _fold_name(raw_name)
    if raw_type == "console":
        named = _type_from_name(name)
        return named if named in {"xbox", "playstation"} else "unknown"
    if raw_type == "media_player":
        named = _type_from_name(name)
        if named in {"firetv", "chromecast"}:
            return named
        return "chromecast"
    if raw_type in {"unknown", "", "network_device"}:
        return _type_from_name(name) or "unknown"
    return "unknown"


def _clean_one_reported(item: Any) -> dict | None:
    if not isinstance(item, dict):
        return None
    raw_type = str(item.get("type") or "unknown").strip().lower().replace("-", "_").replace(" ", "_")
    device_type = _classify_reported_type(raw_type, item.get("name"))
    state = REPORTED_STATES.get(str(item.get("state") or "unknown").strip().lower(), "unknown")
    confidence = REPORTED_CONFIDENCE.get(
        str(item.get("confidence") or "unknown").strip().lower(), "unknown"
    )
    local_control = REPORTED_LOCAL_CONTROL.get(
        str(item.get("local_control") or "unknown").strip().lower(), "unknown"
    )
    simulated = item.get("simulated") is True
    # Echo é fechado para comando local por regra do produto, mesmo que a
    # resposta diga outra coisa; simulado nunca vira confirmado de verdade.
    if device_type == "echo":
        local_control = "closed"
    if simulated:
        local_control = "simulated"
        if confidence == "confirmed":
            confidence = "probable"
    ago = item.get("last_confirmed_ago_s")
    if isinstance(ago, bool) or not isinstance(ago, (int, float)) or ago < 0:
        ago_value = None
    else:
        ago_value = min(int(ago), 7 * 24 * 3600)
    # Allowlist estrita: só estes campos persistem e são expostos. IP, MAC,
    # SSID, hostname ou qualquer campo extra da resposta morrem aqui.
    return {
        "name": _clean_reported_name(item.get("name"), device_type),
        "type": device_type,
        "state": state,
        "confidence": confidence,
        "last_confirmed_ago_s": ago_value,
        "simulated": simulated,
        "local_control": local_control,
    }


def clean_reported_devices(data: Any) -> list[dict] | None:
    """Lista limpa de aparelhos reportados, ou None se a resposta não traz lista.

    Aceita as formas plausíveis do firmware Etapa 3 (devices /
    reported_devices / aparelho único) e devolve só a allowlist do produto.
    Lista vazia explícita devolve []: é o relato honesto de "não achei nada".
    """
    items: Any = None
    if isinstance(data, dict):
        for key in ("reported_devices", "devices", "appliances", "items"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
        if items is None and isinstance(data.get("device"), dict):
            items = [data["device"]]
        if items is None and ("type" in data or "name" in data) and "state" in data:
            items = [data]
    elif isinstance(data, list):
        items = data
    if items is None:
        return None
    cleaned: list[dict] = []
    seen: set[tuple] = set()
    for item in items[:MAX_REPORTED_DEVICES]:
        one = _clean_one_reported(item)
        if one is None:
            continue
        marker = (
            one["name"].lower(),
            one["type"],
            one["state"],
            one["confidence"],
            one["simulated"],
            one["local_control"],
        )
        if marker in seen:
            continue
        seen.add(marker)
        cleaned.append(one)
    type_order = {name: index for index, name in enumerate(REPORTED_TYPE_LABELS)}
    cleaned.sort(key=lambda d: (type_order.get(d["type"], 99), d["name"].lower()))
    return cleaned


def normalize_action(
    command: str, action: Any, target: str | None = None
) -> str | None:
    """Ação tipada e fechada do comando, ou None se o comando não tem ação.

    Levanta GatewayError para ação fora da tabela, ação em comando que não
    aceita ação, ausência onde a ação é obrigatória, ou tipo errado.
    Apelidos ok/confirm viram select. Com alvo informado, vale a tabela
    do alvo: no Xbox só wake, mesmo em device.wake.
    """
    allowed = TARGET_ACTIONS.get((command, target)) if target else None
    if allowed is None:
        allowed = COMMAND_ACTIONS.get(command)
    if allowed is None:
        if action is not None:
            raise GatewayError(
                422, "unknown_action", "este comando nao aceita acao"
            )
        return None
    if action is None:
        if command in REQUIRED_ACTION_COMMANDS:
            raise GatewayError(
                422, "unknown_action", "este comando exige acao da lista fechada"
            )
        return DEFAULT_ACTIONS[command]
    if not isinstance(action, str):
        raise GatewayError(422, "unknown_action", "acao fora da lista fechada")
    normalized = ACTION_ALIASES.get(action.strip().lower(), action.strip().lower())
    if normalized not in allowed:
        raise GatewayError(422, "unknown_action", "acao fora da lista fechada")
    return normalized


def normalize_app(command: str, app: Any) -> str | None:
    """Aplicativo tipado e fechado do device.app.open, ou None nos demais.

    Levanta GatewayError para aplicativo fora da tabela, aplicativo em
    comando que não abre aplicativo, ausência ou tipo errado. Só o valor
    canônico passa; apelido que o firmware aceita não sai do gateway.
    """
    if command not in APP_COMMANDS:
        if app is not None:
            raise GatewayError(
                422, "unknown_app", "este comando nao aceita aplicativo"
            )
        return None
    if not isinstance(app, str) or app not in FIRE_TV_APPS:
        raise GatewayError(422, "unknown_app", "aplicativo fora da lista fechada")
    return app


def normalize_media(command: str, action: str | None, media: Any) -> str | None:
    """Mídia tipada e fechada do device.media, ou None nos demais casos.

    A mídia é opcional e só acompanha play; com stop ela é recusada,
    porque o firmware rejeita qualquer chave além das do contrato.
    Levanta GatewayError para mídia fora da tabela, mídia em comando que
    não toca mídia, ou tipo errado. Só o valor canônico passa; URL,
    endereço ou nome livre nunca saem do gateway.
    """
    if command not in MEDIA_COMMANDS:
        if media is not None:
            raise GatewayError(
                422, "unknown_media", "este comando nao aceita midia"
            )
        return None
    if media is None:
        return None
    if action != "play":
        raise GatewayError(
            422, "unknown_media", "midia so acompanha a acao play"
        )
    if not isinstance(media, str) or media not in MEDIA_ITEMS:
        raise GatewayError(422, "unknown_media", "midia fora da lista fechada")
    return media


def clean_device_action_reason(reason: Any) -> str | None:
    if reason is None:
        return None
    if isinstance(reason, str) and reason in KNOWN_DEVICE_ACTION_REASONS:
        return reason
    return "reason_redacted"


# Estados fechados do reprodutor que a placa pode confirmar no
# Chromecast. Fora desta lista, o estado reportado não persiste: texto
# livre do aparelho/rede não vira registro no servidor.
PLAYER_STATES = {
    "PLAYING",
    "PAUSED",
    "BUFFERING",
    "IDLE",
    "STOPPED",
    "UNKNOWN",
}


def clean_device_action_data(
    action: str | None,
    raw_data: Any,
    reason: str | None,
    app: str | None = None,
    media: str | None = None,
    target: str = "fire-tv-stick",
) -> dict:
    """Allowlist estrita da resposta de ação em aparelho.

    Só alvo fechado, ação/aplicativo/mídia tipados, confirmação de estado,
    de abertura e de reprodução/parada e os marcadores de autorização
    pendente/duplicado. IP, MAC, SSID, hostname, Live ID, endereço do
    aparelho ou qualquer campo extra morrem aqui, antes de persistir ou
    expor. Alvo fora da lista fechada também não aparece.
    """
    closed_targets = set().union(*COMMAND_TARGETS.values())
    data: dict[str, Any] = {
        "target": target if target in closed_targets else "unknown"
    }
    if action in FIRE_TV_ACTIONS or action in MEDIA_ACTIONS:
        data["action"] = action
    if app in FIRE_TV_APPS:
        data["app"] = app
    if media in MEDIA_ITEMS:
        data["media"] = media
    if isinstance(raw_data, dict):
        if isinstance(raw_data.get("state_confirmed"), bool):
            data["state_confirmed"] = raw_data["state_confirmed"]
        if isinstance(raw_data.get("app_opened"), bool):
            data["app_opened"] = raw_data["app_opened"]
        # Confirmação de reprodução/parada do Chromecast: só o estado
        # fechado do reprodutor e os booleanos tipados persistem.
        player_state = raw_data.get("playerState", raw_data.get("player_state"))
        if isinstance(player_state, str) and player_state in PLAYER_STATES:
            data["player_state"] = player_state
        if isinstance(raw_data.get("playing"), bool):
            data["playing"] = raw_data["playing"]
        if isinstance(raw_data.get("stopped"), bool):
            data["stopped"] = raw_data["stopped"]
        if (
            raw_data.get("authorization_required") is True
            or reason == "adb_authorization_required"
        ):
            data["authorization_required"] = True
        if raw_data.get("ambiguous") is True:
            data["ambiguous"] = True
        original = raw_data.get("original_status")
        if isinstance(original, str) and original in RESPONSE_STATES:
            data["original_status"] = original
    elif reason == "adb_authorization_required":
        data["authorization_required"] = True
    return data


def build_envelope(
    device_id: str,
    command: str,
    ttl_seconds: int,
    timeout_ms: int,
    now: int | None = None,
    command_id: str | None = None,
    target: str | None = None,
    action: str | None = None,
    app: str | None = None,
    media: str | None = None,
) -> dict[str, Any]:
    """Envelope exato aceito pelo firmware (Etapas 2 a 6 e acordar o Xbox)."""
    issued = now_epoch() if now is None else now
    resolved_target = target or DEFAULT_TARGETS.get(command, "self")
    normalized_action = normalize_action(command, action, resolved_target)
    normalized_app = normalize_app(command, app)
    normalized_media = normalize_media(command, normalized_action, media)
    if normalized_app:
        params: dict[str, Any] = {"app": normalized_app}
    elif normalized_action:
        # device.media: ação obrigatória e mídia opcional só com play,
        # nenhuma outra chave — o firmware recusa chave fora do contrato.
        params = {"action": normalized_action}
        if normalized_media:
            params["media"] = normalized_media
    else:
        params = {}
    return {
        "version": PROTOCOL_VERSION,
        "command_id": command_id or f"cmd-{secrets.token_hex(12)}",
        "vesta_id": device_id,
        "command": command,
        "target": resolved_target,
        "timeout_ms": timeout_ms,
        "expires_at": issued + min(ttl_seconds, MAX_COMMAND_TTL_SECONDS),
        "params": params,
    }


class GatewayService:
    def __init__(self, config: Config, db: Database, publisher: Publisher | None = None):
        self.config = config
        self.db = db
        self.publisher = publisher
        self.bootstrap_owner()

    def set_publisher(self, publisher: Publisher | None) -> None:
        self.publisher = publisher

    @property
    def mqtt_connected(self) -> bool:
        return bool(self.publisher and self.publisher.connected)

    def bootstrap_owner(self) -> None:
        if not self.config.owner_username:
            return
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users(username, password_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    password_hash=excluded.password_hash,
                    updated_at=excluded.updated_at
                """,
                (
                    self.config.owner_username,
                    self.config.owner_password_hash,
                    now,
                    now,
                ),
            )

    def authenticate(self, username: str, password: str) -> dict | None:
        row = self.db.query_one(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        )
        if row is None or not verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "username": row["username"]}

    def bind_device(self, owner_id: int, device_id: str, display_name: str) -> dict:
        device_id = device_id.strip()
        display_name = display_name.strip()
        if not DEVICE_ID_RE.fullmatch(device_id):
            raise GatewayError(
                422,
                "invalid_device_id",
                "device_id deve seguir o formato vesta- seguido de 6 hexadecimais minusculos",
            )
        if not (1 <= len(display_name) <= 80):
            raise GatewayError(422, "invalid_display_name", "nome da unidade invalido")

        now = now_epoch()
        existing = self.db.query_one(
            "SELECT * FROM devices WHERE device_id = ?", (device_id,)
        )
        if existing is not None and existing["owner_id"] != owner_id:
            raise GatewayError(409, "device_bound_to_another_owner", "unidade ja vinculada")

        with self.db.transaction() as conn:
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices(owner_id, device_id, display_name, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (owner_id, device_id, display_name, now, now),
                )
            else:
                # Revincular uma unidade revogada e uma decisao explicita do dono.
                # Isso nao recria credencial no broker; passwd/ACL continuam fora.
                conn.execute(
                    """
                    UPDATE devices
                    SET display_name = ?, binding_status = 'active', revoked_at = NULL,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (display_name, now, existing["id"]),
                )
        return self.get_device(owner_id, device_id)

    def revoke_device(self, owner_id: int, device_id: str) -> dict:
        device = self._device_row(owner_id, device_id)
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE devices
                SET binding_status = 'revoked', revoked_at = ?, updated_at = ?,
                    reported_devices_json = NULL, reported_devices_at = NULL,
                    reported_devices_state = NULL, reported_devices_command = NULL
                WHERE id = ?
                """,
                (now, now, device["id"]),
            )
        return self.get_device(owner_id, device_id)

    def list_devices(self, owner_id: int) -> list[dict]:
        rows = self.db.query_all(
            "SELECT * FROM devices WHERE owner_id = ? ORDER BY created_at, id",
            (owner_id,),
        )
        return [self._device_to_dict(row) for row in rows]

    def get_device(self, owner_id: int, device_id: str) -> dict:
        return self._device_to_dict(self._device_row(owner_id, device_id))

    def _device_row(self, owner_id: int, device_id: str):
        row = self.db.query_one(
            "SELECT * FROM devices WHERE owner_id = ? AND device_id = ?",
            (owner_id, device_id),
        )
        if row is None:
            raise GatewayError(404, "device_not_found", "unidade nao encontrada")
        return row

    def _device_to_dict(self, row) -> dict:
        last_status = None
        if row["last_status_json"]:
            try:
                # Re-limpa na leitura, igual à lista reportada: banco antigo
                # ou editado à mão não expõe endereço da casa pela API.
                last_status = sanitize(json.loads(row["last_status_json"]))
            except json.JSONDecodeError:
                last_status = None
        reported_devices: list[dict] = []
        if row["reported_devices_json"]:
            try:
                # Re-limpa na leitura: mesmo um banco antigo ou editado à mão
                # não expõe endereço da casa pela API.
                reported_devices = (
                    clean_reported_devices(json.loads(row["reported_devices_json"]))
                    or []
                )
            except json.JSONDecodeError:
                reported_devices = []
        return {
            "device_id": row["device_id"],
            "display_name": row["display_name"],
            "binding_status": row["binding_status"],
            "online": None if row["online"] is None else bool(row["online"]),
            "availability_reason": row["availability_reason"],
            "last_seen_at": row["last_seen_at"],
            "last_status": last_status,
            "last_status_state": row["last_status_state"],
            "last_status_reason": row["last_status_reason"],
            "last_status_at": row["last_status_at"],
            "reported_devices": reported_devices,
            "reported_devices_at": row["reported_devices_at"],
            "reported_devices_state": row["reported_devices_state"],
            "reported_devices_command": row["reported_devices_command"],
            "created_at": row["created_at"],
            "revoked_at": row["revoked_at"],
        }

    def create_command(
        self,
        owner_id: int,
        device_id: str,
        command: str,
        target: str | None = None,
        action: str | None = None,
        app: str | None = None,
        media: str | None = None,
    ) -> dict:
        if command not in ALLOWED_COMMANDS:
            raise GatewayError(422, "unknown_command", "comando fora da lista fechada")
        if command not in IMPLEMENTED_COMMANDS:
            raise GatewayError(
                422,
                "command_not_implemented_yet",
                "comando previsto no protocolo, mas ainda nao implementado nesta etapa",
            )
        if target is None:
            target = DEFAULT_TARGETS[command]
        if not isinstance(target, str) or target not in COMMAND_TARGETS[command]:
            raise GatewayError(
                422, "unknown_target", "alvo fora da lista fechada deste comando"
            )
        normalized_action = normalize_action(command, action, target)
        normalized_app = normalize_app(command, app)
        normalized_media = normalize_media(command, normalized_action, media)

        device = self._device_row(owner_id, device_id)
        if device["binding_status"] != "active":
            raise GatewayError(409, "device_revoked", "unidade revogada no gateway")

        now = now_epoch()
        envelope = build_envelope(
            device_id=device_id,
            command=command,
            ttl_seconds=min(
                self.config.command_ttl_seconds, MAX_COMMAND_TTL_SECONDS
            ),
            timeout_ms=COMMAND_TIMEOUTS_MS.get(
                command, self.config.command_timeout_ms
            ),
            now=now,
            target=target,
            action=normalized_action,
            app=normalized_app,
            media=normalized_media,
        )
        command_id = envelope["command_id"]

        initial_status = "queued"
        initial_reason = None
        if device["online"] == 0:
            initial_status = "failed"
            initial_reason = "device_offline"
        elif not self.mqtt_connected:
            initial_status = "failed"
            initial_reason = "broker_unavailable"

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO commands(
                    command_id, owner_id, device_pk, device_id, command, target,
                    action, app, media, status, reason, envelope_json, timeout_ms,
                    expires_at, created_at, updated_at, final_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    command_id,
                    owner_id,
                    device["id"],
                    device_id,
                    command,
                    envelope["target"],
                    normalized_action,
                    normalized_app,
                    normalized_media,
                    initial_status,
                    initial_reason,
                    json.dumps(envelope, separators=(",", ":")),
                    envelope["timeout_ms"],
                    envelope["expires_at"],
                    now,
                    now,
                    now if initial_status in FINAL_STATES else None,
                ),
            )

        if initial_status in FINAL_STATES:
            return self.get_command(owner_id, command_id)

        topic = f"vesta/{device_id}/cmd"
        try:
            assert self.publisher is not None
            self.publisher.publish(
                topic,
                json.dumps(envelope, separators=(",", ":")).encode(),
                qos=1,
            )
        except Exception as exc:
            # PUBACK ausente e ambiguo: a mensagem pode ter chegado. Nunca
            # repetir automaticamente nem chamar isso de sucesso.
            LOG.warning("falha publicando comando %s: %s", command_id, exc)
            self._update_command(
                command_id,
                status="unverified",
                reason="publish_ack_not_confirmed",
                final=True,
            )
            return self.get_command(owner_id, command_id)

        self._update_command(command_id, status="sent", reason=None, final=False)
        return self.get_command(owner_id, command_id)

    def list_commands(self, owner_id: int, device_id: str, limit: int = 30) -> list[dict]:
        device = self._device_row(owner_id, device_id)
        rows = self.db.query_all(
            """
            SELECT * FROM commands
            WHERE owner_id = ? AND device_pk = ?
            ORDER BY created_at DESC, command_id DESC
            LIMIT ?
            """,
            (owner_id, device["id"], max(1, min(limit, 100))),
        )
        return [self._command_to_dict(row) for row in rows]

    def export_commands(self, owner_id: int, device_id: str) -> dict:
        """Log completo de comandos da unidade, para baixar em arquivo.

        Passa pela mesma limpeza da leitura: resposta re-limpa, motivo
        fora da lista redigido, nenhum envelope cru. Endereço da casa não
        sai nem na exportação.
        """
        device = self._device_row(owner_id, device_id)
        rows = self.db.query_all(
            """
            SELECT * FROM commands
            WHERE owner_id = ? AND device_pk = ?
            ORDER BY created_at DESC, command_id DESC
            """,
            (owner_id, device["id"]),
        )
        commands = [self._command_to_dict(row) for row in rows]
        return {
            "device_id": device_id,
            "display_name": device["display_name"],
            "exported_at": now_epoch(),
            "command_count": len(commands),
            "commands": commands,
        }

    def get_command(self, owner_id: int, command_id: str) -> dict:
        row = self.db.query_one(
            "SELECT * FROM commands WHERE owner_id = ? AND command_id = ?",
            (owner_id, command_id),
        )
        if row is None:
            raise GatewayError(404, "command_not_found", "comando nao encontrado")
        return self._command_to_dict(row)

    def _command_to_dict(self, row) -> dict:
        # Alvo re-limpo na leitura: fora da lista fechada do comando (banco
        # antigo ou editado à mão), não aparece — endereço da casa não sai
        # nem como alvo no histórico ou na exportação.
        target = row["target"]
        if target not in COMMAND_TARGETS.get(row["command"], set()):
            target = "unknown"
        action = row["action"] if "action" in row.keys() else None
        if action not in FIRE_TV_ACTIONS and action not in MEDIA_ACTIONS:
            action = None
        # Ação também é do alvo: tecla de navegação não aparece num
        # comando do Xbox, mesmo gravada à mão no banco.
        allowed_actions = TARGET_ACTIONS.get((row["command"], target))
        if allowed_actions is not None and action not in allowed_actions:
            action = None
        app = row["app"] if "app" in row.keys() else None
        if app not in FIRE_TV_APPS:
            app = None
        media = row["media"] if "media" in row.keys() else None
        if media not in MEDIA_ITEMS:
            media = None
        reason = row["reason"]
        if row["command"] in DEVICE_ACTION_COMMANDS:
            reason = clean_device_action_reason(reason)
        elif isinstance(reason, str):
            reason = sanitize(reason)[:120]
        response_data = None
        if row["response_data_json"]:
            try:
                raw_response = json.loads(row["response_data_json"])
            except json.JSONDecodeError:
                raw_response = None
            # Re-limpa na leitura: mesmo um banco antigo ou editado à mão
            # não expõe endereço da casa pela API.
            if row["command"] in DEVICE_ACTION_COMMANDS:
                response_data = clean_device_action_data(
                    action, raw_response, reason, app, media, target
                )
            elif row["command"] in {"device.discover", "device.presence"}:
                reported = clean_reported_devices(raw_response)
                if reported is not None:
                    response_data = {
                        "reported_devices": reported,
                        "reported_count": len(reported),
                    }
                    if isinstance(raw_response, dict):
                        if raw_response.get("ambiguous") is True:
                            response_data["ambiguous"] = True
                        original = raw_response.get("original_status")
                        if original in RESPONSE_STATES:
                            response_data["original_status"] = original
                else:
                    response_data = sanitize(raw_response)
            else:
                response_data = sanitize(raw_response)
        ambiguous = bool(row["ambiguous"])
        return {
            "command_id": row["command_id"],
            "device_id": row["device_id"],
            "command": row["command"],
            "target": target,
            "action": action,
            "app": app,
            "media": media,
            "status": row["status"],
            "reason": reason,
            "ambiguous": ambiguous,
            "original_status": row["original_status"],
            "needs_real_state_check": bool(
                row["status"] == "duplicate" and ambiguous
            ),
            "response_data": response_data,
            "timeout_ms": row["timeout_ms"],
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "final_at": row["final_at"],
        }

    def handle_mqtt_message(self, topic: str, payload: bytes) -> bool:
        parts = topic.split("/")
        if len(parts) != 3 or parts[0] != "vesta" or parts[2] not in {
            "resp",
            "availability",
        }:
            return False
        device_id = parts[1]
        if not DEVICE_ID_RE.fullmatch(device_id):
            return False

        device = self.db.query_one(
            "SELECT * FROM devices WHERE device_id = ? AND binding_status = 'active'",
            (device_id,),
        )
        if device is None:
            # Unidade desconhecida ou revogada: nao armazenar telemetria dela.
            return False

        try:
            message = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            LOG.warning("payload MQTT invalido em %s", topic)
            return False
        if not isinstance(message, dict):
            return False

        if parts[2] == "availability":
            return self._handle_availability(device, message)
        return self._handle_response(device, message)

    def _handle_availability(self, device, message: dict) -> bool:
        online = message.get("online")
        if not isinstance(online, bool):
            return False
        reason = message.get("reason")
        if reason is not None and not isinstance(reason, str):
            reason = None
        if isinstance(reason, str):
            reason = sanitize(reason)[:120]
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE devices
                SET online = ?, availability_reason = ?, last_seen_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (1 if online else 0, reason, now, now, device["id"]),
            )
        return True

    def _handle_response(self, device, message: dict) -> bool:
        if message.get("version") != PROTOCOL_VERSION:
            return False
        if message.get("vesta_id") != device["device_id"]:
            return False
        command_id = message.get("command_id")
        status = message.get("status")
        if not isinstance(command_id, str) or status not in RESPONSE_STATES:
            return False

        command = self.db.query_one(
            "SELECT * FROM commands WHERE command_id = ? AND device_pk = ?",
            (command_id, device["id"]),
        )
        if command is None:
            return False
        if message.get("command") not in (None, command["command"]):
            return False

        reason = message.get("reason")
        if reason is not None and not isinstance(reason, str):
            reason = None
        if command["command"] in DEVICE_ACTION_COMMANDS:
            # Motivo fora da lista conhecida não persiste nem aparece.
            reason = clean_device_action_reason(reason)
        elif isinstance(reason, str):
            reason = sanitize(reason)[:120]
        raw_data = message.get("data") if isinstance(message.get("data"), dict) else None
        data = sanitize(raw_data) if raw_data is not None else None
        ambiguous = bool(data and data.get("ambiguous") is True)
        original_status = None
        if data and isinstance(data.get("original_status"), str):
            if data["original_status"] in RESPONSE_STATES:
                original_status = data["original_status"]

        # Ação em aparelho: a resposta persistida é só a allowlist
        # (alvo fechado, ação/aplicativo/mídia tipados, state_confirmed,
        # confirmação de reprodução/parada, autorização pendente,
        # duplicado). Endereço da casa não entra em comando, evento nem
        # API, mesmo se o firmware um dia mandar.
        if command["command"] in DEVICE_ACTION_COMMANDS:
            command_action = (
                command["action"] if "action" in command.keys() else None
            )
            command_app = command["app"] if "app" in command.keys() else None
            command_media = (
                command["media"] if "media" in command.keys() else None
            )
            data = clean_device_action_data(
                command_action,
                raw_data,
                reason,
                command_app,
                command_media,
                command["target"],
            )
            ambiguous = data.get("ambiguous") is True
            original_status = data.get("original_status")

        # Descoberta/presença: a resposta persistida é só a lista limpa da
        # allowlist. Endereço da casa não entra em comando, evento nem API,
        # mesmo se o firmware um dia mandar.
        reported: list[dict] | None = None
        if command["command"] in {"device.discover", "device.presence"}:
            reported = clean_reported_devices(raw_data)
            if reported is not None:
                data = {
                    "reported_devices": reported,
                    "reported_count": len(reported),
                }
                if ambiguous:
                    data["ambiguous"] = True
                if original_status:
                    data["original_status"] = original_status

        now = now_epoch()
        # Evento persistido também é allowlist: campo extra de topo da
        # resposta (endereço, rede, nome interno) não entra no banco.
        clean_message: dict[str, Any] = {
            "version": PROTOCOL_VERSION,
            "command_id": command_id,
            "vesta_id": device["device_id"],
            "command": command["command"],
            "target": command["target"],
            "status": status,
            "reason": reason,
        }
        timestamp = message.get("timestamp")
        if isinstance(timestamp, int) and not isinstance(timestamp, bool):
            clean_message["timestamp"] = timestamp
        if data is not None:
            clean_message["data"] = data
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO command_events(command_id, status, reason, payload_json, received_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    command_id,
                    status,
                    reason,
                    json.dumps(clean_message, separators=(",", ":")),
                    now,
                ),
            )

            current_status = command["status"]
            # Nao rebaixar um estado final para received/processing tardio.
            # Uma resposta final tardia pode substituir o timeout observado
            # pelo gateway, porque ela e a confirmacao real da unidade.
            should_update = not (
                current_status in FINAL_STATES and status not in FINAL_STATES
            )
            if should_update:
                conn.execute(
                    """
                    UPDATE commands
                    SET status = ?, reason = ?, ambiguous = ?,
                        original_status = COALESCE(?, original_status),
                        response_data_json = COALESCE(?, response_data_json),
                        updated_at = ?, final_at = ?
                    WHERE command_id = ?
                    """,
                    (
                        status,
                        reason,
                        1 if ambiguous else int(command["ambiguous"]),
                        original_status,
                        json.dumps(data, separators=(",", ":")) if data is not None else None,
                        now,
                        now if status in FINAL_STATES else command["final_at"],
                        command_id,
                    ),
                )

            conn.execute(
                "UPDATE devices SET online = 1, last_seen_at = ?, updated_at = ? WHERE id = ?",
                (now, now, device["id"]),
            )

            # Lista reportada só muda com confirmação da unidade. Duplicado
            # (ambíguo ou não) não reexecutou, então não atualiza a lista nem
            # vira sucesso; falha/timeout também não apagam o último relato.
            if (
                reported is not None
                and status in {"success", "unverified"}
                and not ambiguous
                and should_update
            ):
                merged = self._merge_reported(
                    device, command, status, reported
                )
                if merged is not None:
                    conn.execute(
                        """
                        UPDATE devices
                        SET reported_devices_json = ?, reported_devices_at = ?,
                            reported_devices_state = ?,
                            reported_devices_command = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            json.dumps(merged, separators=(",", ":")),
                            now,
                            status,
                            command["command"],
                            now,
                            device["id"],
                        ),
                    )

            if (
                command["command"] == "system.status"
                and status in {"success", "unverified", "timeout"}
                and data is not None
            ):
                conn.execute(
                    """
                    UPDATE devices
                    SET last_status_json = ?, last_status_state = ?,
                        last_status_reason = ?, last_status_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        json.dumps(data, separators=(",", ":")),
                        status,
                        reason,
                        now,
                        now,
                        device["id"],
                    ),
                )
        return True

    def _merge_reported(
        self, device, command, status: str, reported: list[dict]
    ) -> list[dict] | None:
        """Como a lista nova entra sem fingir presença eterna.

        - Descoberta/presença de todos com sucesso: substitui a lista inteira
          (aparelho que sumiu sai, lista vazia é relato honesto).
        - Sem confirmação completa (unverified): funde o parcial confirmado
          sem apagar o que já era conhecido; o estado guardado diz que foi
          parcial.
        - Presença de alvo específico: só mexe nos aparelhos daquele alvo.
        """
        target = command["target"]
        if command["command"] == "device.presence" and target != "all":
            if not reported:
                return None
            wanted_types = {"tomada-simulada": "outlet", "echo-dot": "echo"}
            wanted = wanted_types.get(target)
            current = self._current_reported(device)
            kept = [d for d in current if d["type"] != wanted]
            return clean_reported_devices({"devices": kept + reported}) or []
        if status == "success":
            return reported
        current = self._current_reported(device)
        by_key = {
            (d["type"], d["name"].lower(), d["simulated"]): d for d in current
        }
        for item in reported:
            by_key[(item["type"], item["name"].lower(), item["simulated"])] = item
        return clean_reported_devices({"devices": list(by_key.values())}) or []

    def _current_reported(self, device) -> list[dict]:
        if not device["reported_devices_json"]:
            return []
        try:
            return clean_reported_devices(
                json.loads(device["reported_devices_json"])
            ) or []
        except json.JSONDecodeError:
            return []

    def _update_command(
        self, command_id: str, status: str, reason: str | None, final: bool
    ) -> None:
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE commands
                SET status = ?, reason = ?, updated_at = ?, final_at = ?
                WHERE command_id = ?
                """,
                (status, reason, now, now if final else None, command_id),
            )

    def expire_stale_commands(self, now: int | None = None) -> int:
        current = now_epoch() if now is None else now
        rows = self.db.query_all(
            """
            SELECT command_id, created_at, timeout_ms, expires_at
            FROM commands
            WHERE status IN ('queued', 'sent', 'received', 'processing')
            """
        )
        expired = 0
        for row in rows:
            deadline = min(
                row["expires_at"],
                row["created_at"] + (row["timeout_ms"] / 1000) + 15,
            )
            if current > deadline:
                self._update_command(
                    row["command_id"],
                    status="timeout",
                    reason="gateway_no_final_response",
                    final=True,
                )
                expired += 1
        return expired
