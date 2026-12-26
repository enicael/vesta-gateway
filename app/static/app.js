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

function deviceCard(device) {
  const status = device.last_status || {};
  const wifi = status.wifi || {};
  const mqtt = status.mqtt || {};
  const onlineClass = device.online === true ? "yes" : device.online === false ? "no" : "unknown";
  const onlineLabel = device.binding_status === "revoked"
    ? "vínculo revogado"
    : device.online === true ? "online" : device.online === false ? "offline" : "estado ainda desconhecido";
  const commands = state.commands.get(device.device_id) || [];
  const history = commands.length ? commands.map((command) => `
    <div class="command">
      <div>
        <strong>${escapeHtml(command.command)}</strong>
        <small>${escapeHtml(formatTime(command.created_at))} · ${escapeHtml(command.command_id)}</small>
        ${command.reason ? `<small>motivo: ${escapeHtml(command.reason)}</small>` : ""}
        ${command.needs_real_state_check ? `<small class="warning">Duplicado ambíguo: confira o estado real antes de tentar de novo. Não é sucesso automático.</small>` : ""}
      </div>
      <div class="status ${escapeHtml(command.status)}">${escapeHtml(statusLabels[command.status] || command.status)}</div>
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
      ${device.binding_status === "active" ? `<button class="danger" data-action="revoke" data-device="${escapeHtml(device.device_id)}">Revogar vínculo</button>` : ""}
    </div>
    <div class="history"><h4>Histórico de comandos</h4>${history}</div>
  </article>`;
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
