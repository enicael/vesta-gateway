const state = { csrf: "", username: "", devices: [], commands: new Map(), timer: null };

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

function commandLabel(command) {
  if (command.command === "device.app.open") {
    const app = fireAppLabels[command.app] || command.app || "aplicativo";
    return `Fire Stick · abrir ${app}`;
  }
  if (["device.wake", "device.power.on"].includes(command.command)) {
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

function commandStatusLabel(command) {
  const data = command.response_data || {};
  if (
    command.status === "unverified" &&
    command.reason === "app_open_not_confirmed"
  ) {
    return "sem confirmação de abertura";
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

function formatAgo(seconds) {
  if (typeof seconds !== "number") return "confirmação sem tempo reportado";
  if (seconds < 5) return "confirmado agora há pouco";
  if (seconds < 60) return `confirmado há ${Math.floor(seconds)} s`;
  if (seconds < 3600) return `confirmado há ${Math.floor(seconds / 60)} min`;
  return `confirmado há ${Math.floor(seconds / 3600)} h`;
}

function reportedList(device) {
  const reported = Array.isArray(device.reported_devices) ? device.reported_devices : [];
  if (!reported.length) {
    return `<p class="muted">Nenhum aparelho reportado ainda. Toque em Procurar aparelhos e a Vesta procura na rede da casa — só entra aqui o que ela encontrar e confirmar.</p>`;
  }
  const partial = device.reported_devices_state === "unverified"
    ? `<p class="warning">Última procura sem confirmação completa: a lista pode estar parcial. Confira de novo antes de confiar.</p>`
    : "";
  const when = device.reported_devices_at
    ? `<p class="muted">Último relato da Vesta: ${escapeHtml(formatTime(device.reported_devices_at))}. Endereço de rede da casa nunca sai da Vesta — aqui só nome e tipo.</p>`
    : "";
  const items = reported.map((item) => {
    const kind = reportedKind(item);
    return `
      <li>
        <div>
          <strong>${escapeHtml(item.name || typeLabels[item.type] || "Aparelho")}</strong>
          <small>${escapeHtml(typeLabels[item.type] || item.type || "")} · ${escapeHtml(formatAgo(item.last_confirmed_ago_s))}</small>
        </div>
        <span class="tag ${kind}">${escapeHtml(reportedKindLabels[kind])}</span>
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
    ["device.wake", "device.power.on", "device.app.open"].includes(command.command));
  const fireBusy = fireCommands.some((command) =>
    ["queued", "sent", "received", "processing"].includes(command.status));
  const fire = fireState(fireCommands[0]);
  const fireDisabled = device.binding_status !== "active" || fireBusy ? "disabled" : "";
  const history = commands.length ? commands.map((command) => `
    <div class="command">
      <div>
        <strong>${escapeHtml(commandLabel(command))}</strong>
        <small>${escapeHtml(formatTime(command.created_at))} · ${escapeHtml(command.command_id)}</small>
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
    <div class="firetv">
      <h4>Fire TV Stick</h4>
      <p class="muted">Ele fica ligado e a TV apagada: a Vesta invoca o Fire Stick para acordar a TV e navegar por ele. Na primeira vez, a TV pede autorização na tela — é uma vez só.</p>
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
      <p class="fire-state ${escapeHtml(fire.kind)}" role="status">${escapeHtml(fire.text)}</p>
    </div>
    <div class="reported"><h4>Aparelhos reportados pela Vesta</h4>${reportedList(device)}</div>
    <div class="history"><h4>Histórico de comandos</h4>${history}</div>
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
        return `<li>${escapeHtml(typeLabels[type])} ${tag}</li>`;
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

async function refresh() {
  const me = await api("/api/me");
  state.csrf = me.csrf_token;
  state.username = me.username;
  $("#whoami").textContent = `Olá, ${me.username}`;
  $("#broker-state").textContent = me.mqtt_connected ? "broker conectado" : "broker desconectado";

  const data = await api("/api/devices");
  state.devices = data.devices;
  await Promise.all(state.devices.map(async (device) => {
    const result = await api(`/api/devices/${encodeURIComponent(device.device_id)}/commands`);
    state.commands.set(device.device_id, result.commands);
  }));

  $("#devices").innerHTML = state.devices.map(deviceCard).join("");
  $("#devices-empty").hidden = state.devices.length !== 0;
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

$("#devices").addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const deviceId = button.dataset.device;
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

boot();
