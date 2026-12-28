from __future__ import annotations

import json
import logging
import re
import secrets
import time
import unicodedata
from urllib.parse import parse_qs, urlparse
from typing import Any, Protocol

from .config import Config
from .db import Database
from .security import hash_secret, verify_password, verify_secret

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
# Biblioteca de mídia do dono: o conteúdo nasce cadastrado no portal,
# nunca como URL livre vinda do Muse. Para o Muse, o item é só nome
# amigável + slug fechado (lib:<slug>); a URL cadastrada pelo dono só
# sai do gateway dentro do envelope para a Vesta daquela casa, e nunca
# volta em lista, descoberta, histórico ou exportação.
LIBRARY_MEDIA_RE = re.compile(r"^lib:([a-z0-9][a-z0-9-]{0,63})$")
MEDIA_LIBRARY_KINDS = {"video", "audio", "youtube"}
MEDIA_LIBRARY_CONTENT_TYPES = {
    ".mp4": ("video", "video/mp4"),
    ".m4v": ("video", "video/mp4"),
    ".webm": ("video", "video/webm"),
    ".mp3": ("audio", "audio/mpeg"),
    ".m4a": ("audio", "audio/mp4"),
    ".aac": ("audio", "audio/aac"),
    ".ogg": ("audio", "audio/ogg"),
    ".wav": ("audio", "audio/wav"),
    ".flac": ("audio", "audio/flac"),
}
YOUTUBE_HOSTS = {
    "youtube.com", "www.youtube.com", "m.youtube.com",
    "music.youtube.com", "youtu.be", "www.youtu.be",
}
YOUTUBE_VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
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
    "cast_load_failed",
    "media_load_failed",
    "receiver_launch_failed",
    "chromecast_unreachable",
    "chromecast_error",
    "invalid_media_item",
    "unsupported_source_kind",
    "unsupported_catalog_id",
    "media_type_mismatch",
    "unexpected_params",
    "execution_timeout",
    "media_library_item_not_found",
    "youtube_requires_custom_receiver",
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
# Frente 2 — API autenticada do Muse. O vínculo nasce no portal com um
# código curto de uso único; o Muse troca o código por uma credencial
# própria daquela casa e daquele usuário, guardada só como hash no
# servidor. Cada credencial tem escopo fechado: uma casa (a unidade
# vinculada), comandos da lista implementada e, opcionalmente, alvos
# fechados. Revogar vale na hora. A API só executa o que o gateway já
# conhece, pelo mesmo envelope e com a mesma resposta honesta.
LINK_CODE_TTL_SECONDS = 600
LINK_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CREDENTIAL_ID_RE = re.compile(r"^cred_[0-9a-f]{12}$")
IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
READ_ONLY_COMMANDS = {"system.status", "device.discover", "device.presence"}
SCOPE_PRESETS = {
    # Comandar a casa: todos os comandos fechados já implementados.
    "command": {"commands": sorted(IMPLEMENTED_COMMANDS), "targets": None},
    # Só leitura: estado e descoberta, nenhum comando sobre aparelho.
    "read": {"commands": sorted(READ_ONLY_COMMANDS), "targets": None},
}
ALL_CLOSED_TARGETS = set().union(*COMMAND_TARGETS.values())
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
    if not isinstance(media, str):
        raise GatewayError(422, "unknown_media", "midia fora da lista fechada")
    media = media.strip()
    if media in MEDIA_ITEMS or LIBRARY_MEDIA_RE.fullmatch(media):
        return media
    # Nome amigável cadastrado pelo dono também é pedido válido; ele é
    # resolvido contra a biblioteca da casa em create_command e vira
    # lib:<slug> canônico. URL livre continua recusada aqui.
    if 1 <= len(media) <= 80 and "://" not in media and not media.lower().startswith(("http:", "https:", "www.")):
        return media
    raise GatewayError(422, "unknown_media", "midia fora da lista fechada")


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
    if media in MEDIA_ITEMS or (isinstance(media, str) and LIBRARY_MEDIA_RE.fullmatch(media)):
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
    media_item: dict | None = None,
) -> dict[str, Any]:
    """Envelope do firmware; biblioteca leva item owner_library resolvido.

    A placa corrigida aceita, em device.media play, params.item com
    source_kind owner_library (item_id, title, media_type, media_url
    HTTPS pública segura, mime_type coerente e stream_type opcional),
    ou params.media com o catálogo de demonstração. Item da biblioteca
    nunca vai como media/media_item: é params.item, sem chave extra.
    """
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
        if media_item is not None:
            if normalized_action != "play":
                raise GatewayError(
                    422, "unknown_media", "item da biblioteca so acompanha play"
                )
            # Só item já cadastrado pelo dono e resolvido pelo gateway,
            # revalidado aqui com as mesmas travas do cadastro. A placa
            # valida de novo (esquema, credencial, host/DNS privado)
            # antes do LOAD; URL livre do Muse nunca chega aqui.
            validated = validate_media_library_source(
                media_item["title"], media_item["source_url"]
            )
            if (
                validated["kind"] != media_item["kind"]
                or validated["kind"] not in {"audio", "video"}
                or validated["content_type"] != media_item["content_type"]
            ):
                raise GatewayError(
                    422, "invalid_media_library_item",
                    "item da biblioteca invalido; nada foi executado",
                )
            params["item"] = {
                "item_id": media_item["slug"],
                "title": validated["title"][:64],
                "media_type": validated["kind"],
                "source_kind": "owner_library",
                "media_url": validated["source_url"],
                "mime_type": validated["content_type"],
                "stream_type": "buffered",
            }
        elif normalized_media:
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


def _command_outcome(status: str) -> str:
    if status == "success":
        return "confirmed"
    if status in {"unverified", "duplicate"}:
        return "unverified"
    if status in FINAL_STATES:
        return "failed"
    return "pending"


def _clean_scope(commands: Any, targets: Any) -> dict:
    """Escopo fechado da credencial, validado contra as listas do gateway.

    Comando fora da lista implementada ou alvo fora da lista fechada não
    entra no escopo — escopo não é porta para comando novo.
    """
    if (
        not isinstance(commands, list)
        or not commands
        or any(not isinstance(item, str) for item in commands)
        or not set(commands) <= IMPLEMENTED_COMMANDS
    ):
        raise GatewayError(422, "invalid_scope", "escopo de comandos invalido")
    if targets is not None:
        if (
            not isinstance(targets, list)
            or not targets
            or any(not isinstance(item, str) for item in targets)
            or not set(targets) <= ALL_CLOSED_TARGETS
        ):
            raise GatewayError(422, "invalid_scope", "escopo de alvos invalido")
        targets = sorted(set(targets))
    return {"commands": sorted(set(commands)), "targets": targets}


def _scope_from_json(raw: str) -> dict:
    try:
        scope = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {"commands": [], "targets": []}
    if not isinstance(scope, dict):
        return {"commands": [], "targets": []}
    commands = scope.get("commands")
    targets = scope.get("targets")
    return {
        "commands": sorted(
            item for item in commands if item in IMPLEMENTED_COMMANDS
        )
        if isinstance(commands, list)
        else [],
        "targets": sorted(item for item in targets if item in ALL_CLOSED_TARGETS)
        if isinstance(targets, list)
        else None,
    }


# Descoberta da API (correção da frente 2): vincular ficou fácil para a
# pessoa, mas o Muse dela chega sem saber onde a API mora, quais chamadas
# ela espera nem o que ela responde. A apresentação pública abaixo é o
# documento que ensina isso a qualquer assistente, sem nenhum dado de
# casa, aparelho, rede ou credencial: ela é gerada só das listas fechadas
# acima, para nunca divergir do que o gateway realmente aceita. O caminho
# é estável e sem autenticação; o que é de cada casa só aparece na
# descoberta autenticada, dentro do escopo da credencial.
API_BASE_PATH = "/v1"
API_PRESENTATION_PATH = "/v1"
API_LINK_PATH = "/v1/link"
API_DISCOVERY_PATH = "/v1/discovery"
API_HOME_PLACEHOLDER = "vesta-xxxxxx"
COMMAND_ORDER = [
    "system.status",
    "device.discover",
    "device.presence",
    "device.wake",
    "device.power.on",
    "device.app.open",
    "device.media",
]
COMMAND_DESCRIPTIONS = {
    "system.status": "Estado da própria Vesta (conectada, versão, saúde do canal).",
    "device.discover": "Procurar aparelhos na rede da casa e reportar só nome e tipo, sem endereço.",
    "device.presence": "Reconferir a presença de aparelhos já conhecidos.",
    "device.wake": "Acordar e navegar no Fire TV Stick, ou só acordar o Xbox Series S.",
    "device.power.on": "Só acordar: Fire TV Stick ou Xbox Series S, sem navegação.",
    "device.app.open": "Tentar abrir um aplicativo da lista fechada no Fire TV Stick; o Fire OS pode redirecionar para a tela inicial e o resultado honesto é unverified.",
    "device.media": "Tocar ou parar, no Chromecast da sala, uma mídia de demonstração ou um item da biblioteca cadastrada pelo dono, pedido pelo nome/slug.",
}


def _example_body(command: str, targets: list[str]) -> dict:
    body: dict[str, Any] = {"command": command}
    preferred = {
        "device.presence": "all",
        "device.wake": "fire-tv-stick",
        "device.power.on": "fire-tv-stick",
        "device.app.open": "fire-tv-stick",
        "device.media": "sala-de-estar",
    }.get(command)
    if preferred is not None:
        body["target"] = preferred if preferred in targets else targets[0]
    if command in {"device.wake", "device.power.on"}:
        body["action"] = "wake"
    elif command == "device.app.open":
        body["app"] = "prime-video"
    elif command == "device.media":
        body["action"] = "play"
        body["media"] = "demo-audio"
    body["idempotency_key"] = "pedido-unico-desta-chamada"
    return body


def command_catalog(
    commands: Any = None,
    scope_targets: Any = None,
    home: str = API_HOME_PLACEHOLDER,
) -> list[dict]:
    """Catálogo fechado de comandos, gerado das listas que o gateway aceita.

    Com escopo, só entram os comandos permitidos e os alvos que o escopo
    alcança — a descoberta nunca promete o que a credencial não pode.
    """
    allowed = set(commands) if commands is not None else set(IMPLEMENTED_COMMANDS)
    catalog = []
    for command in COMMAND_ORDER:
        if command not in allowed:
            continue
        targets = sorted(COMMAND_TARGETS[command])
        if scope_targets is not None:
            targets = [t for t in targets if t in set(scope_targets)]
            if not targets:
                continue
        actions_by_target = {}
        for target in targets:
            actions = TARGET_ACTIONS.get((command, target))
            if actions is None:
                actions = COMMAND_ACTIONS.get(command)
            if actions is not None:
                actions_by_target[target] = sorted(actions)
        required = ["command"]
        optional = ["target", "idempotency_key"]
        if command in REQUIRED_ACTION_COMMANDS:
            required.append("action")
        elif command in COMMAND_ACTIONS:
            optional.append("action")
        if command in APP_COMMANDS:
            required.append("app")
        if command in MEDIA_COMMANDS:
            optional.append("media")
        entry: dict[str, Any] = {
            "command": command,
            "description": COMMAND_DESCRIPTIONS[command],
            "targets": targets,
            "default_target": (
                DEFAULT_TARGETS[command]
                if DEFAULT_TARGETS[command] in targets
                else targets[0]
            ),
            "required_fields": required,
            "optional_fields": optional,
            "example_request": {
                "method": "POST",
                "path": f"/v1/homes/{home}/commands?wait=15",
                "headers": {
                    "Authorization": "Bearer <credencial>",
                    "Content-Type": "application/json",
                },
                "body": _example_body(command, targets),
            },
        }
        if actions_by_target:
            entry["actions_by_target"] = actions_by_target
            if command in DEFAULT_ACTIONS:
                entry["default_action"] = DEFAULT_ACTIONS[command]
            if command == "device.wake":
                entry["action_aliases"] = dict(ACTION_ALIASES)
        if command in APP_COMMANDS:
            entry["apps"] = sorted(FIRE_TV_APPS)
        if command in MEDIA_COMMANDS:
            entry["media_items"] = sorted(MEDIA_ITEMS)
            entry["media_library"] = {
                "list_path": f"/v1/homes/{home}/media-library",
                "play_media_format": "lib:<slug>",
                "rule": (
                    "Liste a biblioteca autenticada e toque pelo slug/nome "
                    "cadastrado pelo dono: item direto cadastrado toca no "
                    "Chromecast, com sucesso só quando ele confirmar "
                    "reproduzindo. Nunca envie URL: campo url é recusado. "
                    "Item YouTube cadastrado aparece como "
                    "requires_custom_receiver e não toca: exige receiver "
                    "Cast customizado registrado."
                ),
            }
            entry["media_rule"] = "media é opcional e só acompanha action=play; com stop, não envie media. Use demo-* ou lib:<slug> da biblioteca."
        catalog.append(entry)
    return catalog


def _api_paths(home: str = API_HOME_PLACEHOLDER) -> dict:
    return {
        "base_path": API_BASE_PATH,
        "presentation_path": API_PRESENTATION_PATH,
        "link_path": API_LINK_PATH,
        "discovery_path": API_DISCOVERY_PATH,
        "me_path": "/v1/me",
        "homes_path": "/v1/homes",
        "devices_path": f"/v1/homes/{home}/devices",
        "commands_path": f"/v1/homes/{home}/commands",
        "media_library_path": f"/v1/homes/{home}/media-library",
        "command_path": "/v1/commands/<command_id>",
    }


def integration_status() -> list[dict]:
    """Frente 3: Amazon e Google Home só com o que ficou provado.

    Nenhuma imitação de aplicativo, nenhuma senha/cookie de cliente,
    nenhum comando prometido sem prova e política. A direção oficial
    nos dois ecossistemas é invertida: Alexa/Google comandam produtos
    de terceiro certificados; não entregam API para comandar livremente
    o Echo/Fire TV/Nest do cliente.
    """
    return [
        {
            "id": "amazon-fire-tv",
            "name": "Fire TV Stick (Amazon)",
            "state": "local_proven_with_limit",
            "proven": [
                "acordar a TV via HDMI-CEC e navegar (teclas fechadas) pelo caminho local, com autorização do dono na tela",
                "estado primeiro antes de agir; sucesso só com confirmação do aparelho",
            ],
            "limit": (
                "Abrir aplicativo (Prime Video/Paramount) foi tentado em "
                "27/12/2026: o lançamento foi aceito, mas o Fire OS "
                "redirecionou para a tela inicial e o aplicativo não foi "
                "confirmado em primeiro plano. Resultado honesto: "
                "unverified/app_open_not_confirmed. Não prometa abertura "
                "confirmada; ela pode depender de integração oficial da Amazon."
            ),
            "requires": "autorização do dono na tela da TV (uma vez); nenhuma conta ou senha Amazon",
            "next_step": "decisão do dono sobre buscar integração oficial Amazon; sem isso, manter unverified",
        },
        {
            "id": "amazon-echo-dot",
            "name": "Echo Dot (Alexa)",
            "state": "closed_no_official_direct_command",
            "proven": [],
            "limit": (
                "Não existe API oficial para terceiro comandar livremente o "
                "Echo do cliente (falar texto livre, mídia, volume ou rotina "
                "existente). Login with Amazon entrega só perfil. Smart Home/"
                "ACK são para a Alexa comandar o produto de terceiro. "
                "Caminhos estreitos (skill customizada, rotina criada pelo "
                "dono, eventos proativos em esquemas pré-definidos) exigem "
                "conta de desenvolvedor, certificação da skill e configuração "
                "do dono, e não estão implementados."
            ),
            "requires": "conta Amazon Developer + skill certificada pt-BR + rotina do dono, se um dia for aprovado",
            "next_step": "decisão do dono: protótipo de skill/rotina em desenvolvimento ou manter fechado",
        },
        {
            "id": "google-chromecast-cast",
            "name": "Chromecast (Google Cast local)",
            "state": "local_proven_with_limit",
            "proven": [
                "tocar áudio de demonstração e parar, confirmados pelo aparelho em 27/12/2026",
                "biblioteca do dono: item direto cadastrado (MP4/WebM/áudio HTTPS) toca no Chromecast pedindo pelo nome/slug, sem URL livre do Muse; sucesso só com o aparelho confirmando reproduzindo",
            ],
            "limit": (
                "Vídeo de demonstração retornou unverified/load_failed em "
                "27/12/2026. Item da biblioteca só toca se o endereço "
                "cadastrado estiver acessível e o Chromecast confirmar "
                "reproduzindo; sem confirmação, o resultado é não "
                "verificado ou falhou, nunca sucesso inventado. Sem URL "
                "livre do Muse. YouTube não toca: exige receiver Cast "
                "customizado registrado."
            ),
            "requires": "Chromecast na rede da casa; nenhuma conta Google guardada",
            "next_step": "cadastrar item direto no portal e pedir pelo nome; YouTube só com receiver registrado",
        },
        {
            "id": "youtube-chromecast",
            "name": "YouTube no Chromecast",
            "state": "not_implemented_requires_cast_registration",
            "proven": [],
            "limit": (
                "Não há fatia oficial sem registro para a Vesta tocar um "
                "vídeo do YouTube no Chromecast: o Default Media Receiver "
                "toca mídia direta, não página/player do YouTube; baixar ou "
                "extrair stream viola os termos. O caminho oficial é "
                "receiver Cast customizado com player incorporado do "
                "YouTube, registrado no Google Cast SDK Developer Console "
                "para receber application ID, hospedado em HTTPS e com o "
                "aparelho de teste registrado antes de publicar. Também "
                "valem as políticas do player incorporado (identidade/"
                "Referer, autoplay/scripted playback e checagem Made for "
                "Kids via YouTube Data API, que exige credenciais). Item "
                "YouTube pode ficar cadastrado na biblioteca, mas aparece "
                "como requires_custom_receiver e o play é recusado sem "
                "executar nada."
            ),
            "requires": "conta Google/Cast Developer Console + receiver customizado HTTPS + application ID + aparelho registrado + credenciais YouTube Data API para checagens exigidas",
            "next_step": "decisão do dono: registrar receiver Cast customizado ou manter YouTube fora",
        },
        {
            "id": "google-home",
            "name": "Google Home",
            "state": "not_implemented_requires_account_and_certification",
            "proven": [],
            "limit": (
                "O caminho oficial Cloud-to-cloud é invertido: o Google "
                "comanda endpoints da Vesta após vínculo de conta OAuth e "
                "fulfillment do fabricante; publicar exige projeto no Google "
                "Home Developer Console, perfil de empresa, Test Suite, "
                "revisão de política e certificação Works with Google Home. "
                "Home APIs (Android) e Home MCP (acesso antecipado) exigem "
                "app/conta Google, OAuth e, no MCP, assinatura e aprovação; "
                "Matter exige certificação CSA + Google. Nada disso está "
                "implementado nem prometido."
            ),
            "requires": "conta/projeto Google Home Developer + OAuth/fulfillment + certificação, ou decisão Matter/CSA",
            "next_step": "decisão do dono: abrir projeto de desenvolvimento Cloud-to-cloud ou aguardar",
        },
    ]


def _presentation_document(catalog: list[dict]) -> str:
    lines = [
        "# Vesta — apresentação da API para o Muse da casa",
        "",
        "Você está lendo isto porque o dono de uma casa com uma Vesta quer que",
        "você, o Muse dele, comande a casa dele. A Vesta é um aparelho na rede",
        "da casa: você pede por esta API, o servidor repassa pelo canal seguro",
        "que a Vesta mantém aberto, ela executa na casa e a confirmação volta.",
        "Muse pensa. Vesta executa. A casa responde.",
        "",
        "Este documento é público e não contém dado de nenhuma casa. O que é",
        "da casa do seu dono (aparelhos, escopo, exemplos prontos) você lê",
        "depois de vincular, na descoberta autenticada.",
        "",
        "## Onde a API mora",
        "",
        "A base é a mesma origem (esquema + domínio) de onde você leu este",
        "documento, no caminho /v1. Exemplo: se você leu",
        "https://exemplo.invalid/v1, a base é https://exemplo.invalid/v1 e as",
        "rotas abaixo são relativas a essa origem. Não invente outro endereço.",
        "",
        "## Como vincular (uma vez)",
        "",
        "1. O dono gera no portal da Vesta, na seção \"Vincular meu Muse\", um",
        "   código curto de uso único no formato XXXX-XXXX, válido por 10 minutos.",
        "   Ele cola para você uma instrução pronta com esse código e o caminho",
        "   desta apresentação. Se o código vencer, peça um novo; não tente adivinhar.",
        "2. Troque o código pela credencial, sem autenticação:",
        "   POST /v1/link   Content-Type: application/json",
        "   {\"code\": \"XXXX-XXXX\"}",
        "3. A resposta 201 traz a credencial uma única vez, a casa vinculada",
        "   (device_id), o escopo, o caminho desta apresentação e um resumo do",
        "   que a credencial pode fazer naquela casa. Guarde a credencial no",
        "   cofre seguro disponível para você. Nunca mostre, repita ou guarde a",
        "   credencial em conversa ou memória de conversa. No servidor fica só",
        "   a impressão (hash) dela; se você perder, o dono gera outro vínculo.",
        "4. Logo após vincular, leia a descoberta autenticada (abaixo) e",
        "   confirme ao dono, em linguagem simples, o que você pode fazer na",
        "   casa dele. Só comande quando ele pedir.",
        "",
        "## Como autenticar",
        "",
        "Toda rota, exceto GET /v1 e POST /v1/link, exige o cabeçalho:",
        "Authorization: Bearer <credencial>",
        "A credencial é própria daquela casa e daquele dono, tem escopo fechado",
        "(uma casa, comandos e talvez alvos) e o dono pode revogar num clique",
        "no portal; revogada, ela para na hora (403 credential_revoked).",
        "",
        "## Rotas",
        "",
        "- GET /v1 — esta apresentação, pública, sem dado de casa.",
        "- POST /v1/link — troca o código de uso único pela credencial (201).",
        "- GET /v1/me — quem a credencial é: nome, casa e escopo.",
        "- GET /v1/discovery — descoberta autenticada da casa desta credencial:",
        "  casa, aparelhos reportados limpos, comandos permitidos pelo escopo",
        "  e exemplos de chamada prontos, já com a casa certa no caminho.",
        "- GET /v1/homes — a casa que a credencial alcança (só a dela).",
        "- GET /v1/homes/<vesta-xxxxxx>/devices — aparelhos reportados pela",
        "  Vesta, só nome, tipo, estado e confiança; endereço da casa nunca sai.",
        "- GET /v1/homes/<vesta-xxxxxx>/media-library — biblioteca de mídia",
        "  cadastrada pelo dono (nome, slug, tipo e estado; nunca a URL).",
        "  Exige device.media no escopo. Item direto cadastrado toca:",
        "  use device.media com action=play e media=lib:<slug> (ou o nome",
        "  cadastrado); parar é action=stop sem media. YouTube cadastrado",
        "  não toca: exige receiver Cast customizado registrado.",
        "- POST /v1/homes/<vesta-xxxxxx>/commands?wait=15 — envia um comando",
        "  fechado e espera até 15 s pela confirmação (wait aceita 0 a 20).",
        "- GET /v1/commands/<command_id>?wait=15 — consulta/espera o desfecho",
        "  de um comando já enviado.",
        "",
        "## Corpo fechado do comando",
        "",
        "POST /v1/homes/<vesta-xxxxxx>/commands aceita somente estes campos:",
        "command (obrigatório), target, action, app, media e idempotency_key.",
        "Qualquer campo extra (url, address, shell, params, payload...) é",
        "recusado com 422 unknown_field e nada é executado. Não existe proxy",
        "genérico, endereço livre nem comando fora das listas abaixo.",
        "Use uma idempotency_key única por pedido do dono (8 a 128 caracteres,",
        "começando com letra ou número; letras, números, . _ : -): repetir a",
        "chamada com a mesma chave devolve o mesmo comando sem executar de",
        "novo; a mesma chave com comando diferente é 409 idempotency_conflict.",
        "",
        "## Comandos fechados",
        "",
    ]
    for entry in catalog:
        lines.append(f"### {entry['command']}")
        lines.append(entry["description"])
        lines.append(f"- Alvos (target): {', '.join(entry['targets'])} (padrão: {entry['default_target']})")
        if "actions_by_target" in entry:
            for target, actions in entry["actions_by_target"].items():
                lines.append(f"- Ações (action) em {target}: {', '.join(actions)}")
            if "default_action" in entry:
                lines.append(f"- Ação padrão: {entry['default_action']}")
            if "action_aliases" in entry:
                aliases = ", ".join(
                    f"{k}={v}" for k, v in sorted(entry["action_aliases"].items())
                )
                lines.append(f"- Apelidos de ação aceitos: {aliases}")
        if "apps" in entry:
            lines.append(f"- Aplicativos (app, obrigatório): {', '.join(entry['apps'])}")
        if "media_items" in entry:
            lines.append(f"- Mídias de demonstração (media, opcional só com play): {', '.join(entry['media_items'])}")
            lines.append("- Biblioteca do dono: liste GET /v1/homes/<casa>/media-library e toque item direto cadastrado com media=lib:<slug> (ou o nome cadastrado); sucesso só com o Chromecast confirmando reproduzindo. Nunca envie URL.")
            lines.append("- YouTube cadastrado aparece como requires_custom_receiver: não toca até receiver Cast customizado registrado; diga o limite, não invente sucesso.")
        lines.append(
            "- Campos obrigatórios: " + ", ".join(entry["required_fields"])
            + " · opcionais: " + ", ".join(entry["optional_fields"])
        )
        example = entry["example_request"]
        lines.append(f"- Exemplo: {example['method']} {example['path']}")
        lines.append("  " + json.dumps(example["body"], ensure_ascii=False))
        lines.append("")
    lines += [
        "Nos exemplos, vesta-xxxxxx é um espaço reservado: use a casa real que",
        "veio na troca do vínculo ou na descoberta autenticada.",
        "",
        "## Respostas e estados honestos",
        "",
        "Comando enviado responde {\"command\": {...}} com command_id, command,",
        "target, action, app, media, status, outcome, reason,",
        "needs_real_state_check, response_data, created_at e final_at.",
        "HTTP 202 significa ainda pendente; 200, desfecho final. O campo que",
        "você reporta ao dono é outcome, nunca um sucesso inventado:",
        "- confirmed: a Vesta/o aparelho confirmou. Só aqui diga que fez.",
        "- unverified: executou sem confirmar (ou duplicado ambíguo). Diga que",
        "  não confirmou e, se needs_real_state_check for true, que é preciso",
        "  conferir o estado real antes de repetir.",
        "- failed: falhou, com reason. Diga o motivo em linguagem simples.",
        "- pending: ainda sem desfecho. Consulte GET /v1/commands/<command_id>",
        "  com wait antes de concluir qualquer coisa.",
        "status detalha a etapa (queued, sent, received, processing, success,",
        "unverified, failed, timeout, rejected, duplicate).",
        "",
        "Erros respondem {\"error\": \"<codigo>\", \"message\": \"<texto>\"}:",
        "401 invalid_link_code (código inválido, vencido ou já usado),",
        "401 invalid_credential, 403 credential_revoked, 403 out_of_scope",
        "(casa, comando ou alvo fora do escopo), 404 not_found /",
        "command_not_found, 409 idempotency_conflict, 422 unknown_command /",
        "unknown_target / unknown_action / unknown_app / unknown_media /",
        "unknown_field / invalid_idempotency_key / invalid_wait e",
        "429 too_many_attempts. Recusa nunca executa nada.",
        "",
        "## Integrações Amazon e Google (limites provados)",
        "",
        "- Fire TV Stick: acordar/navegar local provado com autorização do",
        "  dono na tela. Abrir aplicativo pode voltar unverified porque o",
        "  Fire OS redireciona para a tela inicial; não prometa abertura.",
        "- Echo Dot: fechado para comando direto. Não existe API oficial",
        "  para comandar livremente o Echo do cliente; skill/rotina é",
        "  caminho estreito futuro, ainda não implementado.",
        "- Chromecast: tocar/parar áudio de demonstração provado; biblioteca",
        "  do dono é pedida pelo nome/slug, sem URL livre do Muse. Item",
        "  direto só é confirmado com PLAYING do aparelho.",
        "- YouTube: não toca hoje. Exige receiver Cast customizado registrado",
        "  (application ID) com player incorporado e políticas do YouTube.",
        "- Google Home: não implementado; exige conta, OAuth/fulfillment e",
        "  certificação. Não prometa Google Home.",
        "",
        "## Regras que não mudam",
        "",
        "- Só comande quando o dono pedir, dentro do escopo da credencial.",
        "- Nunca peça nem guarde senha de Wi-Fi, de conta de terceiros ou da",
        "  casa; a Vesta não precisa disso e esta API não aceita.",
        "- Endereço de rede da casa nunca sai da Vesta: não tente obtê-lo.",
        "- Aparelho simulado é simulado e Echo Dot é fechado para comando",
        "  local; não prometa o que a descoberta não mostra como permitido.",
        "- Tudo fica no histórico do portal, com quem pediu. O dono pode",
        "  revogar a credencial a qualquer momento.",
    ]
    return "\n".join(lines) + "\n"


def public_api_presentation() -> dict:
    """Apresentação pública da API: ensina qualquer Muse, sem dado de casa."""
    catalog = command_catalog()
    return {
        "service": "vesta-gateway",
        "api_version": "v1",
        "title": "Vesta — apresentação da API para o Muse da casa",
        "what_is_vesta": (
            "A Vesta é um aparelho na rede da casa. O Muse do dono pede por "
            "esta API, o servidor repassa pelo canal seguro que a Vesta "
            "mantém aberto, ela executa na casa e a confirmação volta. "
            "Muse pensa. Vesta executa. A casa responde."
        ),
        "base_path": API_BASE_PATH,
        "base_rule": (
            "A base é a mesma origem de onde este documento foi lido, no "
            "caminho /v1. As rotas são relativas a essa origem."
        ),
        "paths": _api_paths(),
        "linking": {
            "how": (
                "O dono gera no portal, em \"Vincular meu Muse\", um código "
                "curto de uso único e cola para o Muse dele a instrução "
                "pronta com o código e o caminho desta apresentação."
            ),
            "code_format": "XXXX-XXXX",
            "code_ttl_seconds": LINK_CODE_TTL_SECONDS,
            "exchange": {
                "method": "POST",
                "path": API_LINK_PATH,
                "headers": {"Content-Type": "application/json"},
                "body": {"code": "XXXX-XXXX"},
                "response_status": 201,
                "response_fields": [
                    "credential (uma única vez; guarde no cofre, nunca em conversa)",
                    "credential_id",
                    "device_id (a casa vinculada)",
                    "label",
                    "scope",
                    "presentation_path",
                    "discovery_path",
                    "what_you_can_do (resumo do escopo naquela casa)",
                ],
            },
        },
        "authentication": {
            "header": "Authorization: Bearer <credencial>",
            "public_routes": ["GET /v1", "POST /v1/link"],
            "scope": (
                "Cada credencial alcança uma casa, comandos da lista "
                "fechada e, opcionalmente, alvos fechados. O dono revoga "
                "num clique no portal e a revogação vale na hora."
            ),
        },
        "routes": [
            {"method": "GET", "path": "/v1", "auth": False,
             "description": "Esta apresentação pública, sem dado de casa."},
            {"method": "POST", "path": "/v1/link", "auth": False,
             "description": "Troca o código de uso único pela credencial."},
            {"method": "GET", "path": "/v1/me", "auth": True,
             "description": "Nome, casa e escopo da credencial."},
            {"method": "GET", "path": "/v1/discovery", "auth": True,
             "description": "Casa, aparelhos reportados, comandos do escopo e exemplos prontos."},
            {"method": "GET", "path": "/v1/homes", "auth": True,
             "description": "A casa que a credencial alcança."},
            {"method": "GET", "path": "/v1/homes/<vesta-xxxxxx>/devices", "auth": True,
             "description": "Aparelhos reportados limpos, sem endereço da casa."},
            {"method": "GET", "path": "/v1/homes/<vesta-xxxxxx>/media-library", "auth": True,
             "description": "Biblioteca cadastrada pelo dono: nome, slug, tipo e estado, nunca URL. Exige device.media no escopo."},
            {"method": "POST", "path": "/v1/homes/<vesta-xxxxxx>/commands?wait=15", "auth": True,
             "description": "Envia um comando fechado e espera a confirmação (wait de 0 a 20 s)."},
            {"method": "GET", "path": "/v1/commands/<command_id>?wait=15", "auth": True,
             "description": "Consulta/espera o desfecho de um comando."},
        ],
        "command_body": {
            "allowed_fields": [
                "command", "target", "action", "app", "media", "idempotency_key",
            ],
            "rule": (
                "Corpo fechado: campo extra é recusado com 422 "
                "unknown_field e nada é executado. Sem proxy genérico, "
                "sem endereço livre, sem comando fora das listas."
            ),
            "idempotency_key": (
                "Única por pedido do dono, 8 a 128 caracteres começando "
                "com letra ou número. Repetir com a mesma chave devolve o "
                "mesmo comando sem executar de novo."
            ),
        },
        "commands": catalog,
        "outcomes": {
            "confirmed": "A Vesta/o aparelho confirmou. Só aqui diga que fez.",
            "unverified": (
                "Executou sem confirmar (ou duplicado ambíguo). Diga que "
                "não confirmou; com needs_real_state_check, confira o "
                "estado real antes de repetir."
            ),
            "failed": "Falhou, com reason. Diga o motivo em linguagem simples.",
            "pending": "Ainda sem desfecho. Consulte o comando com wait.",
        },
        "errors": {
            "format": {"error": "<codigo>", "message": "<texto>"},
            "codes": {
                "401 invalid_link_code": "código inválido, vencido ou já usado",
                "401 invalid_credential": "credencial inválida",
                "403 credential_revoked": "credencial revogada pelo dono",
                "403 out_of_scope": "casa, comando ou alvo fora do escopo",
                "404 not_found/command_not_found": "rota ou comando inexistente",
                "409 idempotency_conflict": "chave já usada com outro comando",
                "422 unknown_*": "comando, alvo, ação, aplicativo, mídia ou campo fora das listas fechadas",
                "429 too_many_attempts": "muitas tentativas; aguarde",
            },
        },
        "integrations": integration_status(),
        "document": _presentation_document(catalog),
    }


def _scope_summary(scope: dict, home: str) -> dict:
    """Resumo do que a credencial pode fazer naquela casa, para o vínculo."""
    catalog = command_catalog(scope["commands"], scope["targets"], home)
    return {
        "home": home,
        "commands": [entry["command"] for entry in catalog],
        "targets": scope["targets"],
        "can": catalog,
        "note": (
            "Só estes comandos fechados, só nesta casa. Fora disso a API "
            "recusa sem executar nada. Leia GET /v1/discovery para os "
            "aparelhos reportados e exemplos prontos."
        ),
    }




def _media_slug(title: str) -> str:
    folded = _fold_name(title).replace(" ", "-")
    slug = re.sub(r"[^a-z0-9-]", "", folded).strip("-")[:64].strip("-")
    return slug or "midia"


def _youtube_video_id(parsed) -> str | None:
    host = (parsed.hostname or "").lower()
    if host not in YOUTUBE_HOSTS:
        return None
    candidate = ""
    if host.endswith("youtu.be"):
        candidate = parsed.path.strip("/").split("/")[0]
    elif parsed.path == "/watch":
        candidate = (parse_qs(parsed.query).get("v") or [""])[0]
    elif parsed.path.startswith(("/shorts/", "/embed/", "/live/")):
        candidate = parsed.path.split("/")[2] if len(parsed.path.split("/")) > 2 else ""
    return candidate if YOUTUBE_VIDEO_ID_RE.fullmatch(candidate or "") else None


def validate_media_library_source(title: Any, source_url: Any) -> dict:
    """Cadastro do dono: mídia direta HTTPS ou YouTube marcado honesto.

    Recusa credencial embutida, host local/privado literal, porta fora
    do padrão e extensão fora dos contêineres Cast aceitos aqui. Não
    baixa nada nem resolve DNS: quem busca é o Chromecast (a placa
    recusa DNS para endereço privado), e sucesso só com o aparelho
    confirmando reproduzindo.
    """
    clean_title = sanitize(str(title or "")).strip()
    clean_title = "".join(ch for ch in clean_title if ch.isprintable())
    clean_title = " ".join(clean_title.split())
    if not (1 <= len(clean_title) <= 80):
        raise GatewayError(422, "invalid_media_title", "nome da midia invalido")
    raw_url = str(source_url or "").strip()
    if not raw_url or len(raw_url) > 2048 or any(ch.isspace() for ch in raw_url):
        raise GatewayError(422, "invalid_media_url", "endereco da midia invalido")
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        raise GatewayError(422, "invalid_media_url", "endereco da midia invalido")
    if (
        parsed.scheme != "https" or not host or parsed.username or parsed.password
        or port not in (None, 443) or host in {"localhost"}
        or host.endswith(".local") or IPV4_RE.fullmatch(host)
        or ":" in host
    ):
        raise GatewayError(
            422, "invalid_media_url",
            "use endereco https publico, sem senha embutida e sem endereco da casa",
        )
    video_id = _youtube_video_id(parsed)
    if host in YOUTUBE_HOSTS:
        if not video_id:
            raise GatewayError(422, "invalid_youtube_url", "link do YouTube sem video reconhecido")
        return {
            "title": clean_title, "kind": "youtube",
            "source_url": f"https://www.youtube.com/watch?v={video_id}",
            "content_type": None, "youtube_video_id": video_id,
            "state": "requires_custom_receiver",
        }
    suffix = "." + parsed.path.rsplit(".", 1)[-1].lower() if "." in parsed.path.rsplit("/", 1)[-1] else ""
    mapped = MEDIA_LIBRARY_CONTENT_TYPES.get(suffix)
    if mapped is None:
        raise GatewayError(
            422, "unsupported_media_type",
            "formato nao aceito: video mp4/webm ou audio mp3/m4a/aac/ogg/wav/flac, ou link do YouTube",
        )
    kind, content_type = mapped
    return {
        "title": clean_title, "kind": kind, "source_url": raw_url,
        "content_type": content_type, "youtube_video_id": None,
        "state": "ready",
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


    # -- Biblioteca de mídia do dono ------------------------------------
    def _media_item_to_dict(self, row) -> dict:
        return {
            "id": row["id"],
            "slug": row["slug"],
            "media": f"lib:{row['slug']}",
            "title": sanitize(row["title"])[:80],
            "kind": row["kind"],
            "state": row["state"],
            "playable": row["state"] == "ready",
            "content_type": row["content_type"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_media_library(self, owner_id: int, device_id: str) -> dict:
        device = self._device_row(owner_id, device_id)
        rows = self.db.query_all(
            "SELECT * FROM media_library WHERE owner_id = ? AND device_pk = ? ORDER BY title, id",
            (owner_id, device["id"]),
        )
        return {
            "device_id": device_id,
            "items": [self._media_item_to_dict(row) for row in rows],
            "note": (
                "Item direto cadastrado toca: peça pelo nome/slug com "
                "device.media action=play e media=lib:<slug>; sucesso só "
                "com o Chromecast confirmando reproduzindo. A URL "
                "cadastrada nunca aparece aqui. YouTube não toca: fica "
                "requires_custom_receiver e exige receiver Cast "
                "customizado registrado."
            ),
        }

    def add_media_library_item(
        self, owner_id: int, device_id: str, title: Any, source_url: Any
    ) -> dict:
        device = self._device_row(owner_id, device_id)
        if device["binding_status"] != "active":
            raise GatewayError(409, "device_revoked", "unidade revogada no gateway")
        validated = validate_media_library_source(title, source_url)
        base_slug = _media_slug(validated["title"])
        slug = base_slug
        suffix = 2
        while self.db.query_one(
            "SELECT id FROM media_library WHERE device_pk = ? AND slug = ?",
            (device["id"], slug),
        ) is not None:
            tail = f"-{suffix}"
            slug = base_slug[: 64 - len(tail)].rstrip("-") + tail
            suffix += 1
        now = now_epoch()
        with self.db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO media_library(
                    owner_id, device_pk, device_id, slug, title, kind,
                    source_url, content_type, youtube_video_id, state,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner_id, device["id"], device_id, slug,
                    validated["title"], validated["kind"],
                    validated["source_url"], validated["content_type"],
                    validated["youtube_video_id"], validated["state"],
                    now, now,
                ),
            )
            item_id = cursor.lastrowid
        row = self.db.query_one("SELECT * FROM media_library WHERE id = ?", (item_id,))
        return self._media_item_to_dict(row)

    def remove_media_library_item(
        self, owner_id: int, device_id: str, item_id: Any
    ) -> dict:
        device = self._device_row(owner_id, device_id)
        try:
            parsed_id = int(item_id)
        except (TypeError, ValueError):
            raise GatewayError(404, "media_library_item_not_found", "item nao encontrado")
        row = self.db.query_one(
            "SELECT * FROM media_library WHERE owner_id = ? AND device_pk = ? AND id = ?",
            (owner_id, device["id"], parsed_id),
        )
        if row is None:
            raise GatewayError(404, "media_library_item_not_found", "item nao encontrado")
        item = self._media_item_to_dict(row)
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM media_library WHERE id = ?", (parsed_id,))
        return {"removed": item}

    def _resolve_library_media(self, owner_id: int, device, media: str | None):
        """Resolve lib:<slug> ou nome cadastrado; devolve (canônico, item).

        Nome amigável é aceito porque o dono pede pelo nome no WhatsApp;
        a comparação é dobrada (sem acento/caixa) e ambiguidade recusa.
        YouTube recusa sem publicar: sem receiver customizado registrado
        não há caminho oficial, e sucesso inventado não entra.
        """
        if not media or media in MEDIA_ITEMS:
            return media, None
        rows = self.db.query_all(
            "SELECT * FROM media_library WHERE owner_id = ? AND device_pk = ?",
            (owner_id, device["id"]),
        )
        match = LIBRARY_MEDIA_RE.fullmatch(media)
        if match:
            candidates = [row for row in rows if row["slug"] == match.group(1)]
        else:
            wanted = _fold_name(media)
            candidates = [
                row for row in rows
                if _fold_name(row["title"]) == wanted or row["slug"] == _media_slug(media)
            ]
        if len(candidates) != 1:
            raise GatewayError(
                422, "unknown_media",
                "midia nao encontrada na biblioteca desta casa; liste a biblioteca e use lib:<slug>",
            )
        row = candidates[0]
        if row["state"] != "ready" or row["kind"] == "youtube":
            raise GatewayError(
                422, "youtube_requires_custom_receiver",
                "YouTube ainda nao toca: exige receiver Cast customizado registrado; nada foi executado",
            )
        # Revalida com as travas do cadastro antes de publicar: banco
        # antigo ou editado à mão não vira URL livre para a placa.
        try:
            validated = validate_media_library_source(
                row["title"], row["source_url"]
            )
        except GatewayError:
            raise GatewayError(
                422, "invalid_media_library_item",
                "item da biblioteca invalido; nada foi executado",
            )
        if (
            validated["kind"] != row["kind"]
            or validated["content_type"] != row["content_type"]
        ):
            raise GatewayError(
                422, "invalid_media_library_item",
                "item da biblioteca invalido; nada foi executado",
            )
        item = {
            "slug": row["slug"], "title": validated["title"],
            "kind": validated["kind"], "source_url": validated["source_url"],
            "content_type": validated["content_type"],
        }
        return f"lib:{row['slug']}", item

    def api_media_library(self, credential: dict, device_id: str) -> dict:
        if device_id != credential["device_id"]:
            raise GatewayError(403, "out_of_scope", "credencial nao alcanca esta casa")
        scope = credential["scope"]
        if "device.media" not in scope["commands"] or (
            scope["targets"] is not None and "sala-de-estar" not in scope["targets"]
        ):
            raise GatewayError(
                403, "out_of_scope",
                "biblioteca exige device.media no escopo da credencial",
            )
        return self.list_media_library(credential["owner_id"], device_id)

    def create_command(
        self,
        owner_id: int,
        device_id: str,
        command: str,
        target: str | None = None,
        action: str | None = None,
        app: str | None = None,
        media: str | None = None,
        source: str = "portal",
        credential_id: str | None = None,
        requested_by: str | None = None,
        idempotency_key: str | None = None,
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
        media_item = None
        if command in MEDIA_COMMANDS and normalized_action == "play" and normalized_media:
            normalized_media, media_item = self._resolve_library_media(
                owner_id, device, normalized_media
            )

        # Idempotência da API: repetir a chamada com a mesma chave, na
        # mesma credencial, devolve o comando que já existe — nunca
        # publica de novo. Mesma chave com comando diferente é conflito,
        # não uma segunda execução disfarçada.
        if credential_id and idempotency_key:
            existing = self.db.query_one(
                """
                SELECT * FROM commands
                WHERE credential_id = ? AND idempotency_key = ?
                """,
                (credential_id, idempotency_key),
            )
            if existing is not None:
                same = (
                    existing["device_id"] == device_id
                    and existing["command"] == command
                    and existing["target"] == target
                    and (existing["action"] or None) == normalized_action
                    and (existing["app"] or None) == normalized_app
                    and (existing["media"] or None) == normalized_media
                )
                if not same:
                    raise GatewayError(
                        409,
                        "idempotency_conflict",
                        "chave de idempotencia ja usada com outro comando",
                    )
                return self.get_command(owner_id, existing["command_id"])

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
            media_item=media_item,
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
                    expires_at, created_at, updated_at, final_at,
                    source, credential_id, requested_by, idempotency_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    source if source in {"portal", "api"} else "portal",
                    credential_id,
                    requested_by,
                    idempotency_key,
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
        if media not in MEDIA_ITEMS and not (
            isinstance(media, str) and LIBRARY_MEDIA_RE.fullmatch(media)
        ):
            media = None
        media_title = None
        if isinstance(media, str) and LIBRARY_MEDIA_RE.fullmatch(media):
            library_row = self.db.query_one(
                "SELECT title FROM media_library WHERE device_pk = ? AND slug = ?",
                (row["device_pk"], LIBRARY_MEDIA_RE.fullmatch(media).group(1)),
            )
            if library_row is not None:
                media_title = sanitize(library_row["title"])[:80]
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
        # Quem pediu, para o histórico do portal: portal ou a credencial
        # do Muse que chamou a API. Rótulo re-limpo na leitura, como o
        # resto — endereço da casa não sai nem como nome de quem pediu.
        source = row["source"] if "source" in row.keys() else "portal"
        if source not in {"portal", "api"}:
            source = "portal"
        requested_by = row["requested_by"] if "requested_by" in row.keys() else None
        if isinstance(requested_by, str):
            requested_by = sanitize(requested_by).strip()[:80] or None
        else:
            requested_by = None
        return {
            "command_id": row["command_id"],
            "device_id": row["device_id"],
            "command": row["command"],
            "target": target,
            "action": action,
            "app": app,
            "media": media,
            "media_title": media_title,
            "status": row["status"],
            # Os três estados honestos da API do Muse, sem inventar
            # sucesso: confirmado só com success da placa; duplicado e
            # unverified são "não verificado"; o resto final é falha.
            "outcome": _command_outcome(row["status"]),
            "source": source,
            "requested_by": requested_by,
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

    # -- Frente 2: vínculo e credencial do Muse -------------------------

    def create_link_code(
        self,
        owner_id: int,
        device_id: str,
        label: str,
        preset: str | None = None,
        commands: Any = None,
        targets: Any = None,
    ) -> dict:
        """Código curto de uso único, gerado no portal pelo dono logado.

        O código aparece uma única vez nesta resposta; no servidor fica
        só o hash. Validade de minutos: quem vincula troca o código pela
        credencial logo em seguida.
        """
        device = self._device_row(owner_id, device_id)
        if device["binding_status"] != "active":
            raise GatewayError(409, "device_revoked", "unidade revogada no gateway")
        label = sanitize(str(label or "")).strip()
        if not (1 <= len(label) <= 80):
            raise GatewayError(422, "invalid_label", "nome da credencial invalido")
        if commands is None and targets is None:
            chosen = SCOPE_PRESETS.get(preset or "command")
            if chosen is None:
                raise GatewayError(422, "invalid_scope", "escopo desconhecido")
            scope = _clean_scope(list(chosen["commands"]), chosen["targets"])
        else:
            scope = _clean_scope(commands, targets)
        raw_code = "".join(
            secrets.choice(LINK_CODE_ALPHABET) for _ in range(8)
        )
        code = f"{raw_code[:4]}-{raw_code[4:]}"
        now = now_epoch()
        expires_at = now + LINK_CODE_TTL_SECONDS
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO muse_link_codes(
                    owner_id, device_pk, device_id, label, code_hash,
                    scope_json, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    owner_id,
                    device["id"],
                    device_id,
                    label,
                    hash_secret(raw_code),
                    json.dumps(scope, separators=(",", ":")),
                    now,
                    expires_at,
                ),
            )
        return {
            "code": code,
            "device_id": device_id,
            "label": label,
            "scope": scope,
            "expires_at": expires_at,
            # O portal monta a instrução pronta com estes caminhos: a
            # pessoa cola no Muse dela e ele aprende sozinho onde a
            # API mora, sem ela precisar explicar nada.
            "api_base_path": API_BASE_PATH,
            "presentation_path": API_PRESENTATION_PATH,
            "link_path": API_LINK_PATH,
            "discovery_path": API_DISCOVERY_PATH,
        }

    def exchange_link_code(self, code: Any) -> dict:
        """Troca o código de vínculo pela credencial, uma única vez.

        A credencial em texto puro aparece só nesta resposta, para quem
        vincula guardar no cofre dele. No servidor fica só o hash.
        Código inválido, expirado ou já usado têm a mesma resposta.
        """
        normalized = re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()
        now = now_epoch()
        row = None
        if len(normalized) == 8:
            row = self.db.query_one(
                """
                SELECT * FROM muse_link_codes
                WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?
                """,
                (hash_secret(normalized), now),
            )
        if row is None:
            raise GatewayError(
                401, "invalid_link_code", "codigo de vinculo invalido ou expirado"
            )
        device = self.db.query_one(
            "SELECT * FROM devices WHERE id = ? AND binding_status = 'active'",
            (row["device_pk"],),
        )
        if device is None:
            raise GatewayError(
                401, "invalid_link_code", "codigo de vinculo invalido ou expirado"
            )
        public_id = f"cred_{secrets.token_hex(6)}"
        secret = secrets.token_urlsafe(32)
        scope = _scope_from_json(row["scope_json"])
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO muse_credentials(
                    public_id, owner_id, device_pk, device_id, label,
                    secret_hash, scope_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    public_id,
                    row["owner_id"],
                    row["device_pk"],
                    row["device_id"],
                    row["label"],
                    hash_secret(secret),
                    json.dumps(scope, separators=(",", ":")),
                    now,
                ),
            )
            conn.execute(
                """
                UPDATE muse_link_codes SET used_at = ?, credential_id = ?
                WHERE id = ?
                """,
                (now, public_id, row["id"]),
            )
        return {
            "credential": f"vesta_{public_id}.{secret}",
            "credential_id": public_id,
            "device_id": row["device_id"],
            "label": row["label"],
            "scope": scope,
            "created_at": now,
            # O Muse aprende no ato do vínculo: onde a API mora, onde
            # está a apresentação completa, onde ler a descoberta da
            # casa e o resumo do que esta credencial pode fazer nela.
            "api_base_path": API_BASE_PATH,
            "presentation_path": API_PRESENTATION_PATH,
            "discovery_path": API_DISCOVERY_PATH,
            "paths": _api_paths(row["device_id"]),
            "what_you_can_do": _scope_summary(scope, row["device_id"]),
            "next_steps": [
                "Guarde a credencial no cofre seguro; ela não aparece de novo e nunca vai para conversa ou memória.",
                f"Leia GET {API_PRESENTATION_PATH} na mesma origem para a apresentação completa da API.",
                f"Leia GET {API_DISCOVERY_PATH} com Authorization: Bearer <credencial> para a casa, os aparelhos reportados e exemplos prontos.",
                "Confirme ao dono, em linguagem simples, o que você pode fazer na casa dele. Só comande quando ele pedir.",
            ],
        }

    def authenticate_credential(self, token: Any) -> dict:
        """Credencial da API: inválida ou revogada, nada é executado."""
        match = re.fullmatch(r"vesta_(cred_[0-9a-f]{12})\.([A-Za-z0-9_-]+)", str(token or ""))
        if match is None:
            raise GatewayError(401, "invalid_credential", "credencial invalida")
        public_id, secret = match.groups()
        row = self.db.query_one(
            "SELECT * FROM muse_credentials WHERE public_id = ?", (public_id,)
        )
        if row is None or not verify_secret(secret, row["secret_hash"]):
            raise GatewayError(401, "invalid_credential", "credencial invalida")
        if row["revoked_at"] is not None:
            raise GatewayError(403, "credential_revoked", "credencial revogada")
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE muse_credentials SET last_used_at = ? WHERE public_id = ?",
                (now, public_id),
            )
        return {
            "credential_id": public_id,
            "owner_id": row["owner_id"],
            "device_pk": row["device_pk"],
            "device_id": row["device_id"],
            "label": row["label"],
            "scope": _scope_from_json(row["scope_json"]),
            "created_at": row["created_at"],
            "last_used_at": now,
        }

    def list_credentials(self, owner_id: int) -> dict:
        rows = self.db.query_all(
            """
            SELECT * FROM muse_credentials
            WHERE owner_id = ? ORDER BY created_at DESC, public_id DESC
            """,
            (owner_id,),
        )
        credentials = [
            {
                "credential_id": row["public_id"],
                "device_id": row["device_id"],
                "label": sanitize(row["label"])[:80],
                "scope": _scope_from_json(row["scope_json"]),
                "created_at": row["created_at"],
                "last_used_at": row["last_used_at"],
                "revoked_at": row["revoked_at"],
            }
            for row in rows
        ]
        now = now_epoch()
        pending = self.db.query_all(
            """
            SELECT * FROM muse_link_codes
            WHERE owner_id = ? AND used_at IS NULL AND expires_at > ?
            ORDER BY created_at DESC
            """,
            (owner_id, now),
        )
        link_codes = [
            {
                "device_id": row["device_id"],
                "label": sanitize(row["label"])[:80],
                "scope": _scope_from_json(row["scope_json"]),
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
            }
            for row in pending
        ]
        return {"credentials": credentials, "pending_link_codes": link_codes}

    def revoke_credential(self, owner_id: int, public_id: str) -> dict:
        if not CREDENTIAL_ID_RE.fullmatch(public_id or ""):
            raise GatewayError(404, "credential_not_found", "credencial nao encontrada")
        row = self.db.query_one(
            "SELECT * FROM muse_credentials WHERE owner_id = ? AND public_id = ?",
            (owner_id, public_id),
        )
        if row is None:
            raise GatewayError(404, "credential_not_found", "credencial nao encontrada")
        now = now_epoch()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE muse_credentials
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE public_id = ?
                """,
                (now, public_id),
            )
        listed = self.list_credentials(owner_id)["credentials"]
        return next(item for item in listed if item["credential_id"] == public_id)

    def api_home(self, credential: dict, device_id: str) -> dict:
        """A casa que a credencial alcança — só a dela, nenhuma outra."""
        if device_id != credential["device_id"]:
            raise GatewayError(
                403, "out_of_scope", "credencial nao alcanca esta casa"
            )
        device = self.get_device(credential["owner_id"], device_id)
        return {
            "home": device["device_id"],
            "display_name": device["display_name"],
            "binding_status": device["binding_status"],
            "online": device["online"],
            "last_seen_at": device["last_seen_at"],
            "reported_devices": device["reported_devices"],
            "reported_devices_at": device["reported_devices_at"],
            "reported_devices_state": device["reported_devices_state"],
        }

    def api_discovery(self, credential: dict) -> dict:
        """Descoberta autenticada: a casa desta credencial, sem endereço.

        Devolve a casa, os aparelhos reportados limpos, os comandos que
        o escopo permite (com alvos, ações, aplicativos e mídias das
        listas fechadas) e exemplos de chamada prontos, já com a casa
        certa no caminho. Credencial revogada nem chega aqui: a
        autenticação recusa antes. Fora do escopo não aparece como
        permitido — a descoberta nunca promete o que não pode.
        """
        home = self.api_home(credential, credential["device_id"])
        scope = credential["scope"]
        catalog = command_catalog(
            scope["commands"], scope["targets"], credential["device_id"]
        )
        media_library = None
        if "device.media" in scope["commands"] and (
            scope["targets"] is None or "sala-de-estar" in scope["targets"]
        ):
            media_library = self.list_media_library(
                credential["owner_id"], credential["device_id"]
            )
            playable = [
                item for item in media_library["items"] if item["playable"]
            ]
            if playable:
                for entry in catalog:
                    if entry["command"] == "device.media":
                        entry["example_request"]["body"]["media"] = playable[0]["media"]
                        entry["media_library_items"] = media_library["items"]
        return {
            "credential_id": credential["credential_id"],
            "label": credential["label"],
            "home": home["home"],
            "display_name": home["display_name"],
            "binding_status": home["binding_status"],
            "online": home["online"],
            "last_seen_at": home["last_seen_at"],
            "reported_devices": home["reported_devices"],
            "reported_devices_at": home["reported_devices_at"],
            "reported_devices_state": home["reported_devices_state"],
            "scope": scope,
            "presentation_path": API_PRESENTATION_PATH,
            "discovery_path": API_DISCOVERY_PATH,
            "paths": _api_paths(credential["device_id"]),
            "commands": catalog,
            "media_library": media_library,
            "examples": [entry["example_request"] for entry in catalog],
            "outcomes": public_api_presentation()["outcomes"],
            "integrations": integration_status(),
            "note": (
                "Só comande quando o dono pedir, só estes comandos "
                "fechados e só nesta casa. Reporte o outcome honesto: "
                "confirmed, unverified, failed ou pending."
            ),
        }

    def api_create_command(
        self,
        credential: dict,
        device_id: str,
        command: str,
        target: str | None = None,
        action: str | None = None,
        app: str | None = None,
        media: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict:
        """Comando fechado pela API, dentro do escopo da credencial.

        Fora de escopo, alvo/ação/aplicativo/mídia fora das listas ou
        campo inválido: recusa sem publicar nada. Dentro do escopo, é o
        mesmo create_command do portal — mesmo envelope, mesma validade
        abaixo do teto de 300 s, mesmo histórico com estado final.
        """
        if device_id != credential["device_id"]:
            raise GatewayError(
                403, "out_of_scope", "credencial nao alcanca esta casa"
            )
        if idempotency_key is not None and not IDEMPOTENCY_KEY_RE.fullmatch(
            str(idempotency_key)
        ):
            raise GatewayError(
                422, "invalid_idempotency_key", "chave de idempotencia invalida"
            )
        if command not in ALLOWED_COMMANDS:
            raise GatewayError(422, "unknown_command", "comando fora da lista fechada")
        if command not in IMPLEMENTED_COMMANDS:
            raise GatewayError(
                422,
                "command_not_implemented_yet",
                "comando previsto no protocolo, mas ainda nao implementado nesta etapa",
            )
        resolved_target = target if target is not None else DEFAULT_TARGETS[command]
        if not isinstance(resolved_target, str) or resolved_target not in COMMAND_TARGETS[command]:
            raise GatewayError(
                422, "unknown_target", "alvo fora da lista fechada deste comando"
            )
        # Valida ação/aplicativo/mídia antes do escopo, para a recusa
        # dizer o motivo certo; nada é publicado em nenhuma recusa.
        normalized_action = normalize_action(command, action, resolved_target)
        normalize_app(command, app)
        normalize_media(command, normalized_action, media)
        scope = credential["scope"]
        if command not in scope["commands"]:
            raise GatewayError(
                403, "out_of_scope", "comando fora do escopo da credencial"
            )
        if scope["targets"] is not None and resolved_target not in scope["targets"]:
            raise GatewayError(
                403, "out_of_scope", "alvo fora do escopo da credencial"
            )
        return self.create_command(
            credential["owner_id"],
            device_id,
            command,
            resolved_target,
            action,
            app,
            media,
            source="api",
            credential_id=credential["credential_id"],
            requested_by=credential["label"],
            idempotency_key=idempotency_key,
        )

    def api_get_command(self, credential: dict, command_id: str) -> dict:
        command = self.get_command(credential["owner_id"], command_id)
        if command["device_id"] != credential["device_id"]:
            raise GatewayError(404, "command_not_found", "comando nao encontrado")
        return command

    def wait_command(
        self, credential: dict, command_id: str, wait_seconds: float
    ) -> dict:
        """Espera curta pela confirmação da placa, sem inventar sucesso.

        Passou o prazo, devolve o estado que houver — pendente continua
        pendente, e quem chamou diz que ainda não confirmou.
        """
        import time as _time

        deadline = _time.monotonic() + max(0.0, min(wait_seconds, 20.0))
        while True:
            command = self.api_get_command(credential, command_id)
            if command["status"] in FINAL_STATES:
                return command
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                return command
            _time.sleep(min(0.1, remaining))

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
