const state = {
  csrf: "",
  username: "",
  devices: [],
  commands: new Map(),
  timer: null,
  // A tela se redesenha a cada poucos segundos; painel de aparelho aberto
  // e histórico expandido precisam sobreviver ao redesenho.
  openReported: new Set(),
  historyExpanded: new Set(),
  credentials: [],
  pendingLinkCodes: [],
  mediaLibrary: [],
  mediaDeviceId: "",
};

// Histórico: só os últimos cinco na tela; expandir mostra o restante
// carregado e exportar baixa o log completo.
const HISTORY_VISIBLE = 5;
const HISTORY_FETCH_LIMIT = 100;

const $ = (selector) => document.querySelector(selector);

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = state.csrf;
  const response = await fetch(path, {
    ...options,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.message || "Algo não saiu como esperado.");
  return data;
}

function formatTime(epoch) {
  if (!epoch) return "ainda não reportado";
  return new Intl.DateTimeFormat("pt-BR", {
    dateStyle: "short", timeStyle: "medium",
  }).format(new Date(epoch * 1000));
}

function formatUptime(seconds) {
  if (typeof seconds !== "number") return "—";
  if (seconds < 60) return `${Math.floor(seconds)} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`;
  return `${Math.floor(seconds / 86400)} d ${Math.floor((seconds % 86400) / 3600)} h`;
}

const statusLabels = {
  queued: "na fila",
  sent: "enviado",
  received: "recebido pela Vesta",
  processing: "processando",
  success: "confirmado",
  unverified: "sem confirmação completa",
  failed: "falhou",
  timeout: "sem resposta no prazo",
  rejected: "recusado",
  duplicate: "duplicado, não reexecutado",
};

// Etapa 4: ações fechadas do Fire TV Stick, as mesmas da tabela do
// firmware. O portal só manda comando + alvo fechado + ação tipada.
const fireActionLabels = {
  wake: "acordar",
  up: "tecla cima",
  down: "tecla baixo",
  left: "tecla esquerda",
  right: "tecla direita",
  select: "confirmar",
  back: "voltar",
  home: "home",
};

// Etapa 5: aplicativos fechados do Fire TV Stick, os mesmos da tabela
// do firmware. O portal só manda comando + alvo fechado + aplicativo.
const fireAppLabels = {
  "prime-video": "Prime Video",
  paramount: "Paramount",
};

// Etapa 6: ações e mídias fechadas do Chromecast, as mesmas da tabela
// do firmware. O portal só manda comando + alvo fechado + ação/mídia
// tipadas, nunca URL ou endereço.
const castActionLabels = {
  play: "tocar",
  stop: "parar",
};

const castMediaLabels = {
  "demo-video": "vídeo de demonstração",
  "demo-short": "vídeo curto de demonstração",
  "demo-audio": "áudio de demonstração",
};

function commandLabel(command) {
  if (command.command === "device.media") {
    if (command.action === "stop") return "Chromecast · parar";
    const media = command.media_title || castMediaLabels[command.media] || "biblioteca";
    return `Chromecast · tocar ${media}`;
  }
  if (command.command === "device.app.open") {
    const app = fireAppLabels[command.app] || command.app || "aplicativo";
    return `Fire Stick · abrir ${app}`;
  }
  if (["device.wake", "device.power.on"].includes(command.command)) {
    if (command.target === "xbox-series-s") return "Xbox · acordar";
    const action = fireActionLabels[command.action] || command.action || "acordar";
    return `Fire Stick · ${action}`;
  }
  return command.command;
}

// Estado honesto do último comando no Fire Stick. Confirmado só com
// success + state_confirmed da placa; autorização pendente e falta de
// resposta têm nome próprio. Nada aqui presume que a TV ligou.
function fireState(command) {
  if (!command) {
    return {
      kind: "idle",
      text: "Nenhum comando enviado ainda. Toque em Acordar Fire Stick: a Vesta só confirma depois que o aparelho responder — nada aqui presume que a TV ligou.",
    };
  }
  const data = command.response_data || {};
  if (["queued", "sent", "received", "processing"].includes(command.status)) {
    return { kind: "waiting", text: "Comando enviado, aguardando a confirmação da Vesta…" };
  }
  if (command.command === "device.app.open") {
    const app = fireAppLabels[command.app] || "aplicativo";
    if (
      command.status === "success" &&
      data.app_opened === true &&
      data.state_confirmed === true
    ) {
      return { kind: "success", text: `Confirmado pela Vesta: o ${app} abriu e o estado foi conferido.` };
    }
    if (command.status === "success") {
      return { kind: "unverified", text: `A Vesta respondeu sucesso, mas sem a confirmação completa de que o ${app} abriu. Confira a TV antes de confiar.` };
    }
    if (
      command.status === "unverified" &&
      command.reason === "app_open_not_confirmed"
    ) {
      return { kind: "unverified", text: `Sem confirmação completa de que o ${app} abriu. Confira a TV e tente de novo se precisar.` };
    }
  }
  if (command.status === "success" && data.state_confirmed === true) {
    return { kind: "success", text: "Confirmado pela Vesta: o Fire Stick respondeu e o estado foi conferido." };
  }
  if (command.status === "success") {
    return { kind: "unverified", text: "A Vesta respondeu sucesso, mas sem a confirmação de estado do aparelho. Confira a TV antes de confiar." };
  }
  if (
    command.status === "unverified" &&
    (command.reason === "adb_authorization_required" || data.authorization_required === true)
  ) {
    return {
      kind: "authorization",
      text: "Aguardando autorização na TV: na tela do Fire Stick, marque “Sempre permitir a partir deste computador” e confirme. Depois toque em Acordar Fire Stick de novo.",
    };
  }
  if (command.status === "unverified") {
    return { kind: "unverified", text: "Sem confirmação completa do aparelho. Confira a TV e tente de novo se precisar." };
  }
  if (command.status === "timeout") {
    return { kind: "timeout", text: "Sem resposta no prazo. Confira se o Fire Stick está ligado e na mesma rede da Vesta, e tente de novo." };
  }
  if (command.status === "duplicate" && command.needs_real_state_check) {
    return { kind: "unverified", text: "Duplicado ambíguo: confira o estado real da TV antes de tentar de novo. Não é sucesso automático." };
  }
  if (command.status === "duplicate") {
    return { kind: "unverified", text: "Comando duplicado, não reexecutado." };
  }
  return { kind: "failed", text: `O comando ${statusLabels[command.status] || command.status}. Confira a TV e tente de novo.` };
}

// Estado honesto do último comando no Chromecast. Confirmado só com
// success + confirmação do aparelho (reproduzindo no play, parada
// confirmada no stop); sem isso, nada aqui presume que tocou ou parou.
function castState(command) {
  if (!command) {
    return {
      kind: "idle",
      text: "Nenhum comando enviado ainda. Toque em Tocar: a Vesta só confirma depois que o Chromecast responder que está reproduzindo — nada aqui presume que tocou.",
    };
  }
  const data = command.response_data || {};
  if (["queued", "sent", "received", "processing"].includes(command.status)) {
    return { kind: "waiting", text: "Comando enviado, aguardando a confirmação da Vesta…" };
  }
  const playingConfirmed =
    data.state_confirmed === true || data.player_state === "PLAYING" || data.playing === true;
  const stoppedConfirmed =
    data.state_confirmed === true ||
    data.stopped === true ||
    ["IDLE", "STOPPED"].includes(data.player_state);
  if (command.status === "success" && command.action === "play" && playingConfirmed) {
    return { kind: "success", text: "Confirmado pela Vesta: o Chromecast está reproduzindo e o estado foi conferido." };
  }
  if (command.status === "success" && command.action === "stop" && stoppedConfirmed) {
    return { kind: "success", text: "Confirmado pela Vesta: o Chromecast parou e o estado foi conferido." };
  }
  if (command.status === "success") {
    return { kind: "unverified", text: "A Vesta respondeu sucesso, mas sem a confirmação completa do estado do Chromecast. Confira a TV antes de confiar." };
  }
  if (command.status === "unverified") {
    return {
      kind: "unverified",
      text: command.action === "stop"
        ? "Sem confirmação completa de que o Chromecast parou. Confira a TV e tente de novo se precisar."
        : "Sem confirmação completa de que o Chromecast está reproduzindo. Confira a TV e tente de novo se precisar.",
    };
  }
  if (command.status === "timeout") {
    return { kind: "timeout", text: "Sem resposta no prazo. Confira se o Chromecast está ligado e na mesma rede da Vesta, e tente de novo." };
  }
  if (command.status === "duplicate" && command.needs_real_state_check) {
    return { kind: "unverified", text: "Duplicado ambíguo: confira o estado real da TV antes de tentar de novo. Não é sucesso automático." };
  }
  if (command.status === "duplicate") {
    return { kind: "unverified", text: "Comando duplicado, não reexecutado." };
  }
  return { kind: "failed", text: `O comando ${statusLabels[command.status] || command.status}. Confira a TV e tente de novo.` };
}

// Estado honesto do último comando de acordar o Xbox. Confirmado só com
// success + state_confirmed da placa; sem Live ID aprendido e sem
// confirmação de que ligou têm nome e orientação próprios. Nada aqui
// presume que o Xbox ligou.
function xboxState(command) {
  if (!command) {
    return {
      kind: "idle",
      text: "Nenhum comando enviado ainda. Toque em Acordar Xbox: a Vesta confere o estado primeiro e só confirma depois que o Xbox responder que ligou — nada aqui presume que ele ligou.",
    };
  }
  const data = command.response_data || {};
  if (["queued", "sent", "received", "processing"].includes(command.status)) {
    return { kind: "waiting", text: "Comando enviado, aguardando a confirmação da Vesta…" };
  }
  if (command.status === "success" && data.state_confirmed === true) {
    return { kind: "success", text: "Confirmado pela Vesta: o Xbox está ligado e o estado foi conferido." };
  }
  if (command.status === "success") {
    return { kind: "unverified", text: "A Vesta respondeu sucesso, mas sem a confirmação de estado do Xbox. Confira o console antes de confiar." };
  }
  if (
    command.status === "unverified" &&
    command.reason === "xbox_live_id_not_learned"
  ) {
    return {
      kind: "unverified",
      text: "A Vesta ainda não aprendeu o Xbox. Ligue o Xbox uma vez, toque em Procurar aparelhos para a Vesta aprender, e depois tente acordar de novo.",
    };
  }
  if (
    command.status === "unverified" &&
    command.reason === "xbox_wake_not_confirmed"
  ) {
    return {
      kind: "unverified",
      text: "Sem confirmação de que o Xbox ligou. Se ele estiver em Economia de Energia, ele não acorda pela rede: confira o modo de energia nas configurações do console e tente de novo.",
    };
  }
  if (command.status === "unverified") {
    return { kind: "unverified", text: "Sem confirmação completa de que o Xbox ligou. Confira o console e tente de novo se precisar." };
  }
  if (command.status === "timeout") {
    return { kind: "timeout", text: "Sem resposta no prazo. Confira se o Xbox está na tomada e na mesma rede da Vesta, e tente de novo." };
  }
  if (command.status === "duplicate" && command.needs_real_state_check) {
    return { kind: "unverified", text: "Duplicado ambíguo: confira o estado real do Xbox antes de tentar de novo. Não é sucesso automático." };
  }
  if (command.status === "duplicate") {
    return { kind: "unverified", text: "Comando duplicado, não reexecutado." };
  }
  return { kind: "failed", text: `O comando ${statusLabels[command.status] || command.status}. Confira o console e tente de novo.` };
}

function commandStatusLabel(command) {
  const data = command.response_data || {};
  if (
    command.status === "unverified" &&
    ["playback_not_confirmed", "media_not_confirmed", "player_not_confirmed"].includes(command.reason)
  ) {
    return "sem confirmação de reprodução";
  }
  if (
    command.status === "unverified" &&
    command.reason === "stop_not_confirmed"
  ) {
    return "sem confirmação de parada";
  }
  if (
    command.status === "unverified" &&
    command.reason === "app_open_not_confirmed"
  ) {
    return "sem confirmação de abertura";
  }
  if (
    command.status === "unverified" &&
    command.reason === "xbox_live_id_not_learned"
  ) {
    return "Xbox ainda não aprendido";
  }
  if (
    command.status === "unverified" &&
    command.reason === "xbox_wake_not_confirmed"
  ) {
    return "sem confirmação de que o Xbox ligou";
  }
  if (
    command.status === "unverified" &&
    (command.reason === "adb_authorization_required" || data.authorization_required === true)
  ) {
    return "aguardando autorização na TV";
  }
  return statusLabels[command.status] || command.status;
}

const typeLabels = {
  xbox: "Xbox",
  playstation: "PlayStation",
  chromecast: "Chromecast",
  firetv: "Fire TV",
  camera: "Câmera Wi-Fi",
  ac: "Ar-condicionado Wi-Fi",
  outlet: "Tomada / interruptor",
  echo: "Echo Dot",
  unknown: "Aparelho desconhecido",
};

// Estado honesto de um aparelho reportado. Só presente + confirmado +
// não simulado + não fechado acende verde; o resto tem nome próprio.
function reportedKind(item) {
  if (item.simulated) return "simulated";
  if (item.type === "echo" || item.local_control === "closed") return "closed";
  if (item.state === "present" && item.confidence === "confirmed") return "confirmed";
  if (item.state === "present") return "probable";
  return "absent";
}

const reportedKindLabels = {
  confirmed: "plugado e confirmado",
  probable: "provável, ainda não confirmado",
  simulated: "simulado no protótipo",
  closed: "fechado p/ comando local",
  absent: "não confirmado agora",
};

// Desenho próprio de cada tipo, reaproveitando os ícones do Mapa da casa
// (mesmos traços do diagrama, em viewBox 48x48). Aparelho descoberto
// aparece com o desenho dele ao lado do nome.
const deviceIconPaths = {
  xbox: `<path d="M14 18h20a10 10 0 0 1 9.6 13.2l-1.7 5.1a5 5 0 0 1-8.3 2.2L29 34H19l-4.6 4.5a5 5 0 0 1-8.3-2.2L4.4 31.2A10 10 0 0 1 14 18z"/><path d="M15 24v8M11 28h8"/><circle cx="33" cy="25" r="1.6" fill="currentColor"/><circle cx="38" cy="30" r="1.6" fill="currentColor"/>`,
  playstation: `<rect x="17" y="4" width="14" height="40" rx="7"/><path d="M24 4v40" stroke-opacity=".55"/><circle cx="24" cy="14" r="2.4"/>`,
  chromecast: `<rect x="4" y="7" width="40" height="27" rx="3"/><path d="M18 42h12"/><path d="M10 29a8 8 0 0 1 8-8M10 22a15 15 0 0 1 15-15" stroke="#22d3ee"/><circle cx="11" cy="28" r="1.8" fill="#22d3ee" stroke="none"/>`,
  firetv: `<rect x="4" y="7" width="40" height="27" rx="3"/><path d="M18 42h12"/><path d="M20 15l11 5.5-11 5.5z" fill="#fbbf24" stroke="none"/>`,
  camera: `<path d="M6 30a18 14 0 0 1 36 0z"/><path d="M3 30h42"/><circle cx="24" cy="24" r="6"/><circle cx="24" cy="24" r="2.2" fill="#22d3ee" stroke="none"/><path d="M24 36v6M16 45h16"/>`,
  ac: `<rect x="4" y="8" width="40" height="16" rx="4"/><path d="M8 18h32"/><path d="M13 30c0 4-3 4-3 8M24 30c0 4-3 4-3 8M35 30c0 4-3 4-3 8" stroke="#38bdf8"/>`,
  outlet: `<rect x="10" y="6" width="28" height="36" rx="6"/><circle cx="19" cy="20" r="2"/><circle cx="29" cy="20" r="2"/><path d="M24 30v5"/>`,
  echo: `<path d="M13 12a11 5 0 0 1 22 0v22a11 5 0 0 1-22 0z"/><ellipse cx="24" cy="12" rx="11" ry="5"/><path d="M15 20a9 4 0 0 0 18 0" stroke="#fb7185"/>`,
  unknown: `<rect x="8" y="10" width="32" height="28" rx="6"/><path d="M18 42h12"/><circle cx="24" cy="24" r="5"/><path d="M24 19v-3"/>`,
};

function deviceIcon(type) {
  const paths = deviceIconPaths[type] || deviceIconPaths.unknown;
  return `<svg class="device-icon" viewBox="0 0 48 48" width="40" height="40" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
}

const reportedStateLabels = {
  present: "presente na rede da casa",
  absent: "não confirmado agora",
  closed: "fechado para comando local",
  simulated: "simulado no protótipo",
  unknown: "estado ainda desconhecido",
};

const reportedConfidenceLabels = {
  confirmed: "confirmada pela Vesta",
  probable: "provável, ainda não confirmada",
  simulated: "simulada, não é aparelho real",
  unknown: "sem confirmação reportada",
};

function formatAgo(seconds) {
  if (typeof seconds !== "number") return "confirmação sem tempo reportado";
  if (seconds < 5) return "confirmado agora há pouco";
  if (seconds < 60) return `confirmado há ${Math.floor(seconds)} s`;
  if (seconds < 3600) return `confirmado há ${Math.floor(seconds / 60)} min`;
  return `confirmado há ${Math.floor(seconds / 3600)} h`;
}

function reportedKey(device, item) {
  return `${device.device_id}|${item.type}|${String(item.name || "").toLowerCase()}|${item.simulated ? "sim" : "real"}`;
}

// Controle do Fire TV Stick, reaproveitado no painel do aparelho
// reportado e, enquanto ele não for reportado, no cartão da unidade
// (primeira autorização na TV não pode depender da descoberta).
function fireControl(device, fireCommands) {
  const fireBusy = fireCommands.some((command) =>
    ["queued", "sent", "received", "processing"].includes(command.status));
  const fire = fireState(fireCommands[0]);
  const fireDisabled = device.binding_status !== "active" || fireBusy ? "disabled" : "";
  return `
      <p class="muted">Ele fica ligado e a TV apagada: a Vesta invoca o Fire Stick para acordar a TV e navegar por ele. Abrir aplicativo é tentativa honesta: o Fire OS pode voltar para a tela inicial e aí fica sem confirmação. Na primeira vez, a TV pede autorização na tela — é uma vez só.</p>
      <div class="actions">
        <button class="primary" data-action="fire-wake" data-device="${escapeHtml(device.device_id)}" ${fireDisabled}>${fireBusy ? "Aguardando confirmação…" : "Acordar Fire Stick"}</button>
      </div>
      <div class="actions fire-apps">
        <button data-action="fire-app" data-app="prime-video" data-device="${escapeHtml(device.device_id)}" ${fireDisabled}>Abrir Prime Video</button>
        <button data-action="fire-app" data-app="paramount" data-device="${escapeHtml(device.device_id)}" ${fireDisabled}>Abrir Paramount</button>
      </div>
      <div class="remote" role="group" aria-label="Teclas de navegação do Fire Stick">
        <button class="key-up" data-action="fire-key" data-key="up" data-device="${escapeHtml(device.device_id)}" ${fireDisabled} aria-label="Cima">↑</button>
        <button class="key-left" data-action="fire-key" data-key="left" data-device="${escapeHtml(device.device_id)}" ${fireDisabled} aria-label="Esquerda">←</button>
        <button class="key-select" data-action="fire-key" data-key="select" data-device="${escapeHtml(device.device_id)}" ${fireDisabled}>Confirmar</button>
        <button class="key-right" data-action="fire-key" data-key="right" data-device="${escapeHtml(device.device_id)}" ${fireDisabled} aria-label="Direita">→</button>
        <button class="key-down" data-action="fire-key" data-key="down" data-device="${escapeHtml(device.device_id)}" ${fireDisabled} aria-label="Baixo">↓</button>
        <button class="key-back" data-action="fire-key" data-key="back" data-device="${escapeHtml(device.device_id)}" ${fireDisabled}>Voltar</button>
        <button class="key-home" data-action="fire-key" data-key="home" data-device="${escapeHtml(device.device_id)}" ${fireDisabled}>Home</button>
      </div>
      <p class="fire-state ${escapeHtml(fire.kind)}" role="status">${escapeHtml(fire.text)}</p>`;
}

// Controle do Chromecast, no painel do aparelho reportado: tocar a
// demonstração e parar, com o estado honesto do último comando.
function castControl(device, castCommands) {
  const castBusy = castCommands.some((command) =>
    ["queued", "sent", "received", "processing"].includes(command.status));
  const cast = castState(castCommands[0]);
  const castDisabled = device.binding_status !== "active" || castBusy ? "disabled" : "";
  return `
      <p class="muted">A Vesta manda o Chromecast tocar o vídeo de demonstração e parar, e só confirma com o aparelho respondendo o estado. Nada de endereço ou mídia livre sai daqui.</p>
      <div class="actions cast-actions">
        <button class="primary" data-action="cast-play" data-media="demo-video" data-device="${escapeHtml(device.device_id)}" ${castDisabled}>${castBusy ? "Aguardando confirmação…" : "Tocar"}</button>
        <button data-action="cast-stop" data-device="${escapeHtml(device.device_id)}" ${castDisabled}>Parar</button>
      </div>
      <p class="cast-state ${escapeHtml(cast.kind)}" role="status">${escapeHtml(cast.text)}</p>`;
}

// Controle do Xbox, no painel do aparelho reportado: acordar pela rede
// da casa, com o estado honesto do último comando. Só o alvo fechado e
// a ação wake saem daqui; nenhum endereço ou identificador do console.
function xboxControl(device, xboxCommands) {
  const xboxBusy = xboxCommands.some((command) =>
    ["queued", "sent", "received", "processing"].includes(command.status));
  const xbox = xboxState(xboxCommands[0]);
  const xboxDisabled = device.binding_status !== "active" || xboxBusy ? "disabled" : "";
  return `
      <p class="muted">A Vesta acorda o Xbox pela rede da casa, conferindo o estado primeiro: se ele já estiver ligado, confirma na hora; se estiver dormindo, só confirma quando ele responder que ligou.</p>
      <div class="actions xbox-actions">
        <button class="primary" data-action="xbox-wake" data-device="${escapeHtml(device.device_id)}" ${xboxDisabled}>${xboxBusy ? "Aguardando confirmação…" : "Acordar Xbox"}</button>
      </div>
      <p class="xbox-state ${escapeHtml(xbox.kind)}" role="status">${escapeHtml(xbox.text)}</p>`;
}

// Interações possíveis de um aparelho reportado. Controlável mostra o
// controle; o resto mostra a informação honesta dele e o que dá para
// fazer, sem inventar comando que a placa não executa.
function reportedPanel(device, item, fireCommands, searching, castCommands, xboxCommands) {
  const kind = reportedKind(item);
  const controlLabel = item.simulated
    ? "simulado — nenhum comando real sai daqui"
    : item.type === "echo" || item.local_control === "closed"
      ? "fechado para comando local"
      : item.type === "firetv" || item.type === "chromecast" || item.type === "xbox"
        ? "disponível pelo controle abaixo"
        : "ainda sem comando nesta etapa";
  const details = `
    <div class="metrics reported-metrics">
      <div class="metric"><span>Tipo</span><strong>${escapeHtml(typeLabels[item.type] || "Aparelho desconhecido")}</strong></div>
      <div class="metric"><span>Estado</span><strong>${escapeHtml(reportedKindLabels[kind])}</strong></div>
      <div class="metric"><span>Última confirmação</span><strong>${escapeHtml(formatAgo(item.last_confirmed_ago_s))}</strong></div>
      <div class="metric"><span>Confiança</span><strong>${escapeHtml(reportedConfidenceLabels[item.confidence] || reportedConfidenceLabels.unknown)}</strong></div>
      <div class="metric"><span>Controle local</span><strong>${escapeHtml(controlLabel)}</strong></div>
    </div>`;
  if (item.type === "firetv" && !item.simulated) {
    return `<div class="reported-panel">${details}${fireControl(device, fireCommands)}</div>`;
  }
  if (item.type === "chromecast" && !item.simulated) {
    return `<div class="reported-panel">${details}${castControl(device, castCommands || [])}</div>`;
  }
  if (item.type === "xbox" && !item.simulated) {
    return `<div class="reported-panel">${details}${xboxControl(device, xboxCommands || [])}</div>`;
  }
  let note;
  if (item.simulated) {
    note = "Aparelho simulado no protótipo, marcado como simulado ponta a ponta: ele não existe na sua casa e nenhum comando real é enviado para ele.";
  } else if (item.type === "echo" || item.local_control === "closed") {
    note = "O Echo Dot é fechado para comando direto: a Amazon não libera API oficial para comandar o Echo do cliente, a Vesta não tenta comandá-lo, não imita o aplicativo da Amazon e não guarda senha. Ele aparece aqui só como presença conhecida da casa; skill/rotina é caminho futuro ainda não implementado.";
  } else if (item.type === "unknown") {
    note = "A Vesta encontrou este aparelho, mas ainda não identificou o tipo dele. Nada é chutado aqui: confira a presença ou procure de novo para ela tentar reconhecer.";
  } else {
    note = `A Vesta enxerga este ${escapeHtml(typeLabels[item.type] || "aparelho")} na rede da casa, mas ainda não executa comando nele nesta etapa. O que dá para fazer agora é conferir a presença dele.`;
  }
  const disabled = device.binding_status !== "active" || searching ? "disabled" : "";
  return `
    <div class="reported-panel">
      ${details}
      <p class="muted">${note}</p>
      <div class="actions">
        <button data-action="presence" data-device="${escapeHtml(device.device_id)}" ${disabled}>Conferir presença</button>
        <button data-action="discover" data-device="${escapeHtml(device.device_id)}" ${disabled}>${searching ? "Procurando aparelhos…" : "Procurar aparelhos"}</button>
      </div>
    </div>`;
}

function reportedList(device, fireCommands, searching, castCommands, xboxCommands) {
  const reported = Array.isArray(device.reported_devices) ? device.reported_devices : [];
  if (!reported.length) {
    return `<p class="muted">Nenhum aparelho reportado ainda. Toque em Procurar aparelhos e a Vesta procura na rede da casa — só entra aqui o que ela encontrar e confirmar.</p>`;
  }
  const partial = device.reported_devices_state === "unverified"
    ? `<p class="warning">Última procura sem confirmação completa: a lista pode estar parcial. Confira de novo antes de confiar.</p>`
    : "";
  const when = device.reported_devices_at
    ? `<p class="muted">Último relato da Vesta: ${escapeHtml(formatTime(device.reported_devices_at))}. Endereço de rede da casa nunca sai da Vesta — aqui só nome e tipo. Toque num aparelho para ver as interações dele.</p>`
    : "";
  const items = reported.map((item) => {
    const kind = reportedKind(item);
    const key = reportedKey(device, item);
    const open = state.openReported.has(key);
    return `
      <li class="reported-item ${kind}${open ? " open" : ""}">
        <button type="button" class="reported-head" data-action="reported-toggle"
          data-device="${escapeHtml(device.device_id)}" data-reported-key="${escapeHtml(key)}"
          aria-expanded="${open ? "true" : "false"}">
          <span class="reported-icon">${deviceIcon(item.type)}</span>
          <span class="reported-name">
            <strong>${escapeHtml(item.name || typeLabels[item.type] || "Aparelho")}</strong>
            <small>${escapeHtml(typeLabels[item.type] || item.type || "")} · ${escapeHtml(formatAgo(item.last_confirmed_ago_s))}</small>
          </span>
          <span class="tag ${kind}">${escapeHtml(reportedKindLabels[kind])}</span>
          <span class="reported-chevron" aria-hidden="true">${open ? "▾" : "▸"}</span>
        </button>
        ${open ? reportedPanel(device, item, fireCommands, searching, castCommands, xboxCommands) : ""}
      </li>`;
  }).join("");
  return `${partial}<ul class="device-types reported">${items}</ul>${when}`;
}

function deviceCard(device) {
  const status = device.last_status || {};
  const wifi = status.wifi || {};
  const mqtt = status.mqtt || {};
  const onlineClass = device.online === true ? "yes" : device.online === false ? "no" : "unknown";
  const onlineLabel = device.binding_status === "revoked"
    ? "vínculo revogado"
    : device.online === true ? "online" : device.online === false ? "offline" : "estado ainda desconhecido";
  const commands = state.commands.get(device.device_id) || [];
  const searching = commands.some((command) =>
    ["device.discover", "device.presence"].includes(command.command) &&
    ["queued", "sent", "received", "processing"].includes(command.status));
  const fireCommands = commands.filter((command) =>
    command.command === "device.app.open" ||
    (["device.wake", "device.power.on"].includes(command.command) &&
      command.target === "fire-tv-stick"));
  const castCommands = commands.filter((command) =>
    command.command === "device.media");
  const xboxCommands = commands.filter((command) =>
    ["device.wake", "device.power.on"].includes(command.command) &&
    command.target === "xbox-series-s");
  const reportedItems = Array.isArray(device.reported_devices) ? device.reported_devices : [];
  const fireReported = reportedItems.some((item) => item.type === "firetv" && !item.simulated);
  const historyExpanded = state.historyExpanded.has(device.device_id);
  const visibleCommands = historyExpanded ? commands : commands.slice(0, HISTORY_VISIBLE);
  const history = commands.length ? visibleCommands.map((command) => `
    <div class="command">
      <div>
        <strong>${escapeHtml(commandLabel(command))}</strong>
        <small>${escapeHtml(formatTime(command.created_at))} · ${escapeHtml(command.command_id)}</small>
        ${command.source === "api" ? `<small>pedido pela API · ${escapeHtml(command.requested_by || "Muse vinculado")}</small>` : ""}
        ${command.reason ? `<small>motivo: ${escapeHtml(command.reason)}</small>` : ""}
        ${command.needs_real_state_check ? `<small class="warning">Duplicado ambíguo: confira o estado real antes de tentar de novo. Não é sucesso automático.</small>` : ""}
      </div>
      <div class="status ${escapeHtml(command.status)}">${escapeHtml(commandStatusLabel(command))}</div>
    </div>`).join("") : `<p class="muted">Nenhum comando registrado ainda.</p>`;

  return `
  <article class="device">
    <div class="device-head">
      <div>
        <h3>${escapeHtml(device.display_name)}</h3>
        <div class="device-id">${escapeHtml(device.device_id)}</div>
      </div>
      <div class="online ${onlineClass}"><span class="dot"></span>${escapeHtml(onlineLabel)}</div>
    </div>
    <div class="metrics">
      <div class="metric"><span>Último sinal</span><strong>${escapeHtml(formatTime(device.last_seen_at))}</strong></div>
      <div class="metric"><span>Firmware</span><strong>${escapeHtml(status.firmware_version || "—")}</strong></div>
      <div class="metric"><span>Tempo ligada</span><strong>${escapeHtml(formatUptime(status.uptime_s))}</strong></div>
      <div class="metric"><span>Wi-Fi</span><strong>${wifi.connected === true ? `conectada${typeof wifi.rssi_dbm === "number" ? ` · ${wifi.rssi_dbm} dBm` : ""}` : wifi.connected === false ? "desconectada" : "—"}</strong></div>
      <div class="metric"><span>Broker</span><strong>${mqtt.connected === true ? "conectada" : mqtt.connected === false ? "desconectada" : "—"}</strong></div>
      <div class="metric"><span>Último status</span><strong>${escapeHtml(device.last_status_state ? (statusLabels[device.last_status_state] || device.last_status_state) : "ainda não pedido")}</strong></div>
    </div>
    <div class="actions">
      <button class="primary" data-action="status" data-device="${escapeHtml(device.device_id)}" ${device.binding_status !== "active" ? "disabled" : ""}>Pedir status agora</button>
      <button data-action="discover" data-device="${escapeHtml(device.device_id)}" ${device.binding_status !== "active" || searching ? "disabled" : ""}>${searching ? "Procurando aparelhos…" : "Procurar aparelhos"}</button>
      <button data-action="presence" data-device="${escapeHtml(device.device_id)}" ${device.binding_status !== "active" || searching ? "disabled" : ""}>Conferir presença</button>
      ${device.binding_status === "active" ? `<button class="danger" data-action="revoke" data-device="${escapeHtml(device.device_id)}">Revogar vínculo</button>` : ""}
    </div>
    ${fireReported ? "" : `
    <div class="firetv">
      <h4>Fire TV Stick</h4>
      <p class="muted">Ele ainda não foi reportado pela Vesta nesta lista. O controle fica aqui para a primeira autorização na TV; depois que ele for descoberto, o controle mora no aparelho, na lista abaixo.</p>
      ${fireControl(device, fireCommands)}
    </div>`}
    <div class="reported"><h4>Aparelhos reportados pela Vesta</h4>${reportedList(device, fireCommands, searching, castCommands, xboxCommands)}</div>
    <div class="history">
      <div class="history-head">
        <h4>Histórico de comandos</h4>
        <div class="actions history-actions">
          ${commands.length > HISTORY_VISIBLE ? `<button type="button" data-action="history-toggle" data-device="${escapeHtml(device.device_id)}" aria-expanded="${historyExpanded ? "true" : "false"}">${historyExpanded ? "Mostrar só os últimos cinco" : `Ver mais comandos (${commands.length - HISTORY_VISIBLE})`}</button>` : ""}
          ${commands.length ? `<button type="button" data-action="history-export" data-device="${escapeHtml(device.device_id)}">Exportar log completo</button>` : ""}
        </div>
      </div>
      ${commands.length && !historyExpanded && commands.length > HISTORY_VISIBLE ? `<p class="muted">Mostrando os últimos ${HISTORY_VISIBLE} de ${commands.length} comandos carregados. Expanda para ver mais ou exporte o log completo.</p>` : ""}
      ${history}
    </div>
  </article>`;
}

function updateDiagram(me) {
  const center = $("#vesta-center");
  const nameEl = $("#diagram-device-name");
  const stateEl = $("#diagram-device-state");
  const link = $("#link-muse");
  const flow = $("#flow-dot");
  if (!center || !nameEl || !stateEl || !link) return;

  const active = state.devices.find((d) => d.binding_status === "active") || state.devices[0];
  center.classList.remove("online", "offline", "unknown");
  link.classList.remove("online", "offline", "unknown");

  if (!active) {
    center.classList.add("unknown");
    link.classList.add("unknown");
    nameEl.textContent = "Nenhuma Vesta vinculada";
    stateEl.textContent = "vincule a primeira unidade abaixo";
    if (flow) flow.setAttribute("opacity", "0");
  } else {
    const online = active.online === true;
    const known = active.online === true || active.online === false;
    center.classList.add(online ? "online" : known ? "offline" : "unknown");
    // A linha Muse->Vesta só acende cheia com broker conectado E unidade online.
    link.classList.add(me.mqtt_connected && online ? "online" : known || !me.mqtt_connected ? "offline" : "unknown");
    nameEl.textContent = active.display_name || active.device_id;
    stateEl.textContent = active.binding_status === "revoked"
      ? `${active.device_id} · vínculo revogado`
      : online ? `${active.device_id} · online, confirmada`
      : known ? `${active.device_id} · offline no último sinal`
      : `${active.device_id} · estado ainda desconhecido`;
    if (flow) flow.setAttribute("opacity", me.mqtt_connected && online ? "1" : "0");
  }

  // Aparelhos: só acende o que a Vesta reportou de verdade. Confirmado
  // aceso verde; provável tracejado; simulado âmbar; Echo fechado rosa;
  // ausente ou sem report volta ao estado honesto, sem presença eterna.
  const defaultLabels = {
    xbox: "possível plugar",
    playstation: "possível plugar",
    chromecast: "possível plugar",
    firetv: "possível plugar",
    camera: "possível plugar",
    ac: "possível plugar",
    outlet: "simulado no protótipo",
    echo: "fechado p/ comando local",
  };
  const kindRank = { confirmed: 4, probable: 3, simulated: 2, closed: 1, absent: 0 };
  const bestByType = new Map();
  const reportedItems =
    active && active.binding_status === "active" && Array.isArray(active.reported_devices)
      ? active.reported_devices
      : [];
  for (const item of reportedItems) {
    const type = String(item.type || "").toLowerCase();
    const kind = reportedKind(item);
    if (!bestByType.has(type) || kindRank[kind] > kindRank[bestByType.get(type)]) {
      bestByType.set(type, kind);
    }
  }
  document.querySelectorAll("#diagram .node[data-device-type]").forEach((node) => {
    const type = node.dataset.deviceType;
    const kind = bestByType.get(type);
    node.classList.remove("plugged", "probable", "simulated-reported", "closed-reported");
    const label = node.querySelector(".node-state");
    if (kind === "confirmed") {
      node.classList.add("plugged");
      if (label) label.textContent = "plugado e confirmado";
    } else if (kind === "probable") {
      node.classList.add("probable");
      if (label) label.textContent = "provável, ainda não confirmado";
    } else if (kind === "simulated") {
      node.classList.add("simulated-reported");
      if (label) label.textContent = "simulado no protótipo";
    } else if (kind === "closed") {
      node.classList.add("closed-reported");
      if (label) label.textContent = "fechado p/ comando local";
    } else if (kind === "absent") {
      if (label) label.textContent = "não confirmado agora";
    } else if (label) {
      label.textContent = defaultLabels[type] || "possível plugar";
    }
  });
  document.querySelectorAll("#diagram .link[data-link-type]").forEach((linkEl) => {
    const kind = bestByType.get(linkEl.dataset.linkType);
    linkEl.classList.toggle("plugged", kind === "confirmed");
    linkEl.classList.toggle("probable", kind === "probable");
  });

  // Nota e catálogo de tipos acompanham o relato real, sem fingir.
  const note = $("#diagram-note");
  if (note) {
    note.textContent = reportedItems.length
      ? `A Vesta reportou ${reportedItems.length} aparelho(s) no último relato. Só acende verde o que está presente e confirmado; provável fica tracejado, simulado âmbar e Echo fechado. Endereço de rede da casa nunca sai da Vesta.`
      : "Nenhum aparelho foi reportado ainda, então todos aparecem como caminho possível. Toque em Procurar aparelhos no cartão da sua Vesta: o que ela encontrar e confirmar acende aqui — endereço de rede da casa nunca sai da Vesta.";
  }
  const typesList = $("#device-types");
  if (typesList) {
    typesList.innerHTML = Object.keys(typeLabels)
      .filter((type) => type !== "unknown")
      .map((type) => {
        const kind = bestByType.get(type);
        const tag = kind
          ? `<span class="tag ${kind}">${escapeHtml(reportedKindLabels[kind])}</span>`
          : type === "outlet"
            ? `<span class="tag simulated">simulado</span>`
            : type === "echo"
              ? `<span class="tag closed">fechado</span>`
              : `<span class="tag">possível</span>`;
        return `<li><span class="catalog-type">${deviceIcon(type)}${escapeHtml(typeLabels[type])}</span> ${tag}</li>`;
      })
      .join("");
  }
}

// Jornada de primeira instalação: tela de espera que percebe a unidade
// chegando e muda sozinha (o apontamento automático confiável do desenho).
// Estados honestos: sem unidade ou sem confirmação = esperando; online
// reportado = chegou. Nada aqui inventa chegada.
function updateArrival(me) {
  const banner = $("#arrival-banner");
  const title = $("#arrival-title");
  const text = $("#arrival-text");
  const address = $("#portal-address");
  if (address) address.textContent = window.location.origin;
  if (!banner || !title || !text) return;

  const active = state.devices.find((d) => d.binding_status === "active");
  banner.classList.remove("waiting", "arrived", "offline");
  if (!active) {
    banner.classList.add("waiting");
    title.textContent = "Esperando sua Vesta…";
    text.textContent = "Deixe esta tela aberta e siga os passos abaixo. Quando a Vesta entrar no ar e confirmar com o servidor, esta tela muda sozinha para “Sua Vesta chegou”.";
  } else if (active.online === true) {
    banner.classList.add("arrived");
    title.textContent = "Sua Vesta chegou";
    text.textContent = `${active.display_name || active.device_id} está online e confirmada. Veja o mapa da casa abaixo — os aparelhos aparecem conforme forem encontrados e confirmados.`;
  } else if (active.online === false) {
    banner.classList.add("offline");
    title.textContent = "Sua Vesta está offline no último sinal";
    text.textContent = "Confira se ela está ligada na tomada e perto do roteador. Esta tela continua olhando e muda sozinha quando ela voltar.";
  } else {
    banner.classList.add("waiting");
    title.textContent = "Esperando sua Vesta confirmar…";
    text.textContent = me.mqtt_connected
      ? "A unidade está vinculada, mas ainda não confirmou presença. Deixe esta tela aberta; ela muda sozinha quando a confirmação chegar."
      : "O servidor ainda não está falando com o canal das unidades, então nenhuma chegada pode ser confirmada agora. Esta tela continua olhando.";
  }
}

// Frente 2: credenciais do Muse vinculadas a esta conta. A tela mostra
// escopo e último uso, nunca a credencial — ela só apareceu uma vez,
// para quem vinculou. Revogar é um clique e vale na hora.
function scopeLabel(scope) {
  const commands = (scope && scope.commands) || [];
  const readOnly = ["system.status", "device.discover", "device.presence"];
  const kind = commands.every((command) => readOnly.includes(command))
    ? "só leitura"
    : "comandar a casa";
  const targets = scope && scope.targets
    ? ` · alvos: ${scope.targets.join(", ")}`
    : "";
  return `${kind} · ${commands.length} comandos fechados${targets}`;
}

function renderCredentials() {
  const select = $("#muse-device");
  const current = select.value;
  const active = state.devices.filter((device) => device.binding_status === "active");
  select.innerHTML = active.map((device) =>
    `<option value="${escapeHtml(device.device_id)}">${escapeHtml(device.display_name)} (${escapeHtml(device.device_id)})</option>`
  ).join("");
  if (active.some((device) => device.device_id === current)) select.value = current;

  const pending = state.pendingLinkCodes.map((link) => `
    <div class="command">
      <div>
        <strong>${escapeHtml(link.label)}</strong>
        <small>código de vínculo aguardando troca · ${escapeHtml(link.device_id)} · vence ${escapeHtml(formatTime(link.expires_at))}</small>
        <small>${escapeHtml(scopeLabel(link.scope))}</small>
      </div>
      <div class="status unverified">aguardando</div>
    </div>`).join("");
  const credentials = state.credentials.map((credential) => `
    <div class="command">
      <div>
        <strong>${escapeHtml(credential.label)}</strong>
        <small>${escapeHtml(credential.device_id)} · vinculada ${escapeHtml(formatTime(credential.created_at))}</small>
        <small>${escapeHtml(scopeLabel(credential.scope))}</small>
        <small>último uso: ${credential.last_used_at ? escapeHtml(formatTime(credential.last_used_at)) : "ainda não usada"}</small>
        ${credential.revoked_at ? `<small class="warning">revogada em ${escapeHtml(formatTime(credential.revoked_at))} — não comanda mais nada.</small>` : ""}
      </div>
      ${credential.revoked_at
        ? `<div class="status failed">revogada</div>`
        : `<button type="button" class="danger" data-revoke-credential="${escapeHtml(credential.credential_id)}">Revogar</button>`}
    </div>`).join("");
  $("#muse-credentials").innerHTML = pending + credentials;
  $("#muse-credentials-empty").hidden = Boolean(pending || credentials);
}

function renderMediaLibrary() {
  const select = $("#media-device");
  const current = state.mediaDeviceId || select.value;
  const active = state.devices.filter((device) => device.binding_status === "active");
  select.innerHTML = active.map((device) =>
    `<option value="${escapeHtml(device.device_id)}">${escapeHtml(device.display_name)} (${escapeHtml(device.device_id)})</option>`
  ).join("");
  if (active.some((device) => device.device_id === current)) select.value = current;
  state.mediaDeviceId = select.value || "";
  const kindLabels = { video: "vídeo", audio: "música", youtube: "YouTube" };
  $("#media-library").innerHTML = state.mediaLibrary.map((item) => `
    <div class="command">
      <div>
        <strong>${escapeHtml(item.title)}</strong>
        <small>${escapeHtml(kindLabels[item.kind] || item.kind)} · peça pelo nome ou por ${escapeHtml(item.media)}</small>
        ${item.playable
          ? `<small>pronto para pedir; confirmação só com o Chromecast reproduzindo</small>`
          : `<small class="warning">ainda não toca: YouTube exige receiver Cast customizado registrado</small>`}
      </div>
      <div class="actions">
        <button type="button" class="primary" data-media-play="${escapeHtml(item.media)}" ${item.playable ? "" : "disabled"}>Tocar</button>
        <button type="button" class="danger" data-media-remove="${escapeHtml(item.id)}">Remover</button>
      </div>
    </div>`).join("");
  $("#media-library-empty").hidden = state.mediaLibrary.length !== 0;
}

async function refresh() {
  const me = await api("/api/me");
  state.csrf = me.csrf_token;
  state.username = me.username;
  $("#whoami").textContent = `Olá, ${me.username}`;
  $("#broker-state").textContent = me.mqtt_connected ? "broker conectado" : "broker desconectado";

  const data = await api("/api/devices");
  state.devices = data.devices;
  await Promise.all(state.devices.map(async (device) => {
    const result = await api(`/api/devices/${encodeURIComponent(device.device_id)}/commands?limit=${HISTORY_FETCH_LIMIT}`);
    state.commands.set(device.device_id, result.commands);
  }));

  $("#devices").innerHTML = state.devices.map(deviceCard).join("");
  $("#devices-empty").hidden = state.devices.length !== 0;
  const muse = await api("/api/muse/credentials");
  state.credentials = muse.credentials;
  state.pendingLinkCodes = muse.pending_link_codes;
  renderCredentials();
  const mediaDevice = state.devices.find((device) =>
    device.binding_status === "active" &&
    (!state.mediaDeviceId || device.device_id === state.mediaDeviceId));
  if (mediaDevice) {
    state.mediaDeviceId = mediaDevice.device_id;
    const library = await api(`/api/devices/${encodeURIComponent(mediaDevice.device_id)}/media-library`);
    state.mediaLibrary = library.items;
  } else {
    state.mediaLibrary = [];
  }
  renderMediaLibrary();
  updateDiagram(me);
  updateArrival(me);
}

async function showApp() {
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  await refresh();
  clearInterval(state.timer);
  state.timer = setInterval(() => refresh().catch(() => {}), 3000);
}

async function boot() {
  try {
    await showApp();
  } catch {
    $("#app-view").hidden = true;
    $("#login-view").hidden = false;
  }
}

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#login-error").textContent = "";
  try {
    const data = await api("/api/login", {
      method: "POST",
      body: {
        username: $("#login-username").value,
        password: $("#login-password").value,
      },
    });
    state.csrf = data.csrf_token;
    $("#login-password").value = "";
    await showApp();
  } catch (error) {
    $("#login-error").textContent = error.message;
  }
});

$("#logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: {} }).catch(() => {});
  clearInterval(state.timer);
  state.csrf = "";
  $("#app-view").hidden = true;
  $("#login-view").hidden = false;
});

$("#bind-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#bind-error").textContent = "";
  try {
    await api("/api/devices", {
      method: "POST",
      body: {
        device_id: $("#bind-device-id").value.trim(),
        display_name: $("#bind-display-name").value.trim(),
      },
    });
    event.target.reset();
    await refresh();
  } catch (error) {
    $("#bind-error").textContent = error.message;
  }
});

$("#muse-link-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#muse-link-error").textContent = "";
  try {
    const data = await api("/api/muse/link-codes", {
      method: "POST",
      body: {
        device_id: $("#muse-device").value,
        label: $("#muse-label").value.trim(),
        preset: $("#muse-preset").value,
      },
    });
    // O código aparece uma única vez, aqui. O redesenho de poucos em
    // poucos segundos não apaga esta caixa: ela fica fora da lista.
    $("#muse-code-value").textContent = data.link_code.code;
    $("#muse-code-expiry").textContent =
      `Vence ${formatTime(data.link_code.expires_at)}. Depois da troca, este código não serve mais.`;
    // Instrução pronta para colar no Muse: leva o código e o caminho
    // da apresentação da API nesta mesma origem, para ele aprender
    // sozinho onde a API mora, como vincular e como comandar. A
    // pessoa não precisa explicar nada.
    const origin = window.location.origin;
    const presentationPath = data.link_code.presentation_path || "/v1";
    const linkPath = data.link_code.link_path || "/v1/link";
    const discoveryPath = data.link_code.discovery_path || "/v1/discovery";
    $("#muse-instruction").value = [
      "Vincule-se à minha Vesta para comandar a minha casa quando eu pedir.",
      `1. Leia a apresentação da API em ${origin}${presentationPath} — ela ensina onde a API mora, as chamadas que ela espera e o que ela responde.`,
      `2. Meu código de vínculo, de uso único e válido por poucos minutos, é ${data.link_code.code}. Troque o código agora: POST ${origin}${linkPath} com {"code": "${data.link_code.code}"}.`,
      "3. Guarde a credencial retornada no cofre seguro, sem mostrar nem repetir o valor para mim ou em conversa.",
      `4. Depois leia GET ${origin}${discoveryPath} com Authorization: Bearer <credencial> e me confirme, em linguagem simples, o que você pode fazer na minha casa.`,
      "Só comande quando eu pedir e reporte o desfecho honesto: confirmado, não verificado, falhou ou pendente.",
    ].join("\n");
    $("#muse-copy-feedback").textContent = "";
    $("#muse-code").hidden = false;
    await refresh();
  } catch (error) {
    $("#muse-link-error").textContent = error.message;
  }
});

$("#muse-copy-instruction").addEventListener("click", async () => {
  const instruction = $("#muse-instruction");
  try {
    await navigator.clipboard.writeText(instruction.value);
    $("#muse-copy-feedback").textContent = "Instrução copiada. Cole no seu Muse agora, antes de o código vencer.";
  } catch {
    instruction.focus();
    instruction.select();
    $("#muse-copy-feedback").textContent = "Selecionei a instrução: copie e cole no seu Muse agora, antes de o código vencer.";
  }
});

$("#muse-credentials").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-revoke-credential]");
  if (!button) return;
  if (!confirm("Revogar esta credencial? Ela para de comandar a casa na hora.")) return;
  button.disabled = true;
  try {
    await api(`/api/muse/credentials/${encodeURIComponent(button.dataset.revokeCredential)}/revoke`, {
      method: "POST",
      body: {},
    });
    await refresh();
  } catch (error) {
    alert(error.message);
    button.disabled = false;
  }
});

async function exportHistory(deviceId) {
  const response = await fetch(
    `/api/devices/${encodeURIComponent(deviceId)}/commands/export`,
    { headers: { Accept: "application/json" } },
  );
  if (!response.ok) throw new Error("Não consegui exportar o log agora.");
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `vesta-historico-${deviceId}.json`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

$("#devices").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const deviceId = button.dataset.device;
  // Painel do aparelho e histórico expandido são só tela: alternam o
  // estado guardado e redesenham, sem comando nenhum para a Vesta.
  if (button.dataset.action === "reported-toggle") {
    const key = button.dataset.reportedKey;
    if (state.openReported.has(key)) state.openReported.delete(key);
    else state.openReported.add(key);
    $("#devices").innerHTML = state.devices.map(deviceCard).join("");
    return;
  }
  if (button.dataset.action === "history-toggle") {
    if (state.historyExpanded.has(deviceId)) state.historyExpanded.delete(deviceId);
    else state.historyExpanded.add(deviceId);
    $("#devices").innerHTML = state.devices.map(deviceCard).join("");
    return;
  }
  if (button.dataset.action === "history-export") {
    button.disabled = true;
    try {
      await exportHistory(deviceId);
    } catch (error) {
      alert(error.message);
    } finally {
      button.disabled = false;
    }
    return;
  }
  button.disabled = true;
  try {
    if (button.dataset.action === "status") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: { command: "system.status" },
      });
    }
    if (button.dataset.action === "discover") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: { command: "device.discover" },
      });
    }
    if (button.dataset.action === "presence") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: { command: "device.presence" },
      });
    }
    if (button.dataset.action === "fire-wake") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: { command: "device.wake", target: "fire-tv-stick", action: "wake" },
      });
    }
    if (button.dataset.action === "xbox-wake") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: { command: "device.wake", target: "xbox-series-s", action: "wake" },
      });
    }
    if (button.dataset.action === "fire-app") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: {
          command: "device.app.open",
          target: "fire-tv-stick",
          app: button.dataset.app,
        },
      });
    }
    if (button.dataset.action === "cast-play") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: {
          command: "device.media",
          target: "sala-de-estar",
          action: "play",
          media: button.dataset.media,
        },
      });
    }
    if (button.dataset.action === "cast-stop") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: { command: "device.media", target: "sala-de-estar", action: "stop" },
      });
    }
    if (button.dataset.action === "fire-key") {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: {
          command: "device.wake",
          target: "fire-tv-stick",
          action: button.dataset.key,
        },
      });
    }
    if (button.dataset.action === "revoke") {
      if (!confirm("Revogar o vínculo desta Vesta no gateway? A credencial dela no broker ainda precisa ser removida separadamente.")) return;
      await api(`/api/devices/${encodeURIComponent(deviceId)}/revoke`, {
        method: "POST",
        body: {},
      });
    }
    await refresh();
  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
  }
});

$("#media-device").addEventListener("change", async (event) => {
  state.mediaDeviceId = event.target.value;
  await refresh().catch((error) => alert(error.message));
});

$("#media-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#media-error").textContent = "";
  $("#media-feedback").textContent = "";
  try {
    const deviceId = $("#media-device").value;
    const data = await api(`/api/devices/${encodeURIComponent(deviceId)}/media-library`, {
      method: "POST",
      body: { title: $("#media-name").value, source_url: $("#media-url").value },
    });
    $("#media-name").value = "";
    $("#media-url").value = "";
    $("#media-feedback").textContent = data.item.playable
      ? `Cadastrado: peça ao seu Muse para tocar “${data.item.title}” na TV.`
      : `Cadastrado como YouTube: “${data.item.title}” ainda não toca até existir receiver Cast customizado registrado.`;
    await refresh();
  } catch (error) {
    $("#media-error").textContent = error.message;
  }
});

$("#media-library").addEventListener("click", async (event) => {
  const play = event.target.closest("button[data-media-play]");
  const remove = event.target.closest("button[data-media-remove]");
  if (!play && !remove) return;
  const button = play || remove;
  button.disabled = true;
  try {
    const deviceId = state.mediaDeviceId;
    if (play) {
      await api(`/api/devices/${encodeURIComponent(deviceId)}/commands`, {
        method: "POST",
        body: {
          command: "device.media", target: "sala-de-estar",
          action: "play", media: play.dataset.mediaPlay,
        },
      });
    } else {
      if (!confirm("Remover este conteúdo da biblioteca?")) return;
      await api(`/api/devices/${encodeURIComponent(deviceId)}/media-library/${encodeURIComponent(remove.dataset.mediaRemove)}/remove`, {
        method: "POST", body: {},
      });
    }
    await refresh();
  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
  }
});

$("#media-stop").addEventListener("click", async (event) => {
  if (!state.mediaDeviceId) return;
  event.target.disabled = true;
  try {
    await api(`/api/devices/${encodeURIComponent(state.mediaDeviceId)}/commands`, {
      method: "POST",
      body: { command: "device.media", target: "sala-de-estar", action: "stop" },
    });
    await refresh();
  } catch (error) {
    alert(error.message);
  } finally {
    event.target.disabled = false;
  }
});

boot();
