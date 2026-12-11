let apiBase =
  window.location.protocol === "file:"
    ? "http://localhost:8000"
    : "";

function fallbackApiBase() {
  const host = window.location.hostname || "localhost";
  return `http://${host}:8000`;
}

const state = {
  pollingEnabled: true,
  auditFilter: "ALL",
  quarantineQuery: "",
  lastQuarantine: [],
  lastAudit: [],
};

const els = {
  connectionDot: document.getElementById("connection-dot"),
  connectionText: document.getElementById("connection-text"),
  modeBadge: document.getElementById("mode-badge"),
  apiAlert: document.getElementById("api-alert"),
  pollingBtn: document.getElementById("toggle-polling"),
  pollingState: document.getElementById("polling-state"),
  refreshBtn: document.getElementById("refresh-now"),
  kpiQuarantine: document.getElementById("kpi-quarantine"),
  kpiQuarantineChip: document.getElementById("kpi-quarantine-chip"),
  kpiFwBackend: document.getElementById("kpi-fw-backend"),
  kpiAuditTotal: document.getElementById("kpi-audit-total"),
  kpiBlockedRate: document.getElementById("kpi-blocked-rate"),
  kpiLastSync: document.getElementById("kpi-last-sync"),
  kpiModels: document.getElementById("kpi-models"),
  kpiModelsChip: document.getElementById("kpi-models-chip"),
  kpiFeatures: document.getElementById("kpi-features"),
  kpiThreshold: document.getElementById("kpi-threshold"),
  qCount: document.getElementById("q-count"),
  qSearch: document.getElementById("quarantine-search"),
  qBody: document.getElementById("quarantine-body"),
  auditBody: document.getElementById("audit-body"),
  toastContainer: document.getElementById("toast-container"),
};

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(message, isError = false) {
  const toast = document.createElement("div");
  toast.className = `toast${isError ? " toast-error" : ""}`;
  toast.textContent = message;
  els.toastContainer.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

function setConnectionStatus(online) {
  els.connectionDot.className = `pulse-dot ${online ? "online" : "offline"}`;
  els.connectionText.textContent = online ? "En línea" : "Sin conexión";
  els.apiAlert.classList.toggle("hidden", online);
}

function formatRemainingTTL(expiresAtSec) {
  const diffSec = Math.max(0, Math.floor(expiresAtSec - Date.now() / 1000));
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${mins}m ${String(secs).padStart(2, "0")}s`;
}

function decisionClass(action) {
  const norm = String(action || "").toUpperCase();
  if (norm.includes("BLOCK")) return "dec-block";
  if (norm.includes("ALERT")) return "dec-alert";
  return "dec-allow";
}

function renderQuarantine() {
  const query = state.quarantineQuery.trim().toLowerCase();
  const filtered = state.lastQuarantine.filter((item) => {
    if (!query) return true;
    const ip = String(item.ip || "").toLowerCase();
    const atk = String(item.attack_type || "DDoS").toLowerCase();
    return ip.includes(query) || atk.includes(query);
  });

  if (filtered.length === 0) {
    els.qBody.innerHTML = `
      <tr>
        <td colspan="4" class="empty-cell">
          ${query ? "Sin coincidencias para el filtro actual" : "Sin IPs bloqueadas actualmente"}
        </td>
      </tr>`;
    return;
  }

  els.qBody.innerHTML = filtered
    .map((item) => {
      const ip = escapeHtml(item.ip);
      const attack = escapeHtml(item.attack_type || "DDoS");
      const ttl = formatRemainingTTL(Number(item.expires_at || 0));
      return `
        <tr>
          <td><span class="ip-tag">${ip}</span></td>
          <td><span class="attack-pill">${attack}</span></td>
          <td><code>${ttl}</code></td>
          <td class="td-right">
            <button class="btn-release" type="button" data-release-ip="${ip}">
              Liberar
            </button>
          </td>
        </tr>`;
    })
    .join("");
}

function renderAudit() {
  const filtered = state.lastAudit
    .slice()
    .reverse()
    .filter((ev) => {
      if (state.auditFilter === "ALL") return true;
      return String(ev.action || "").toUpperCase().includes(state.auditFilter);
    });

  if (filtered.length === 0) {
    els.auditBody.innerHTML = `
      <tr>
        <td colspan="5" class="empty-cell">Sin eventos registrados para este filtro</td>
      </tr>`;
    return;
  }

  els.auditBody.innerHTML = filtered
    .map((ev) => {
      const time = new Date(Number(ev.timestamp || 0) * 1000).toLocaleTimeString();
      const ip = escapeHtml(ev.src_ip || "--");
      const attack = escapeHtml(ev.attack_type || "--");
      const probPct = Math.max(0, Math.min(100, Number(ev.prob_attack || 0) * 100));
      const fillTier = probPct >= 80 ? "high" : probPct >= 50 ? "mid" : "";
      const action = escapeHtml(ev.action || "ALLOW");

      return `
        <tr>
          <td><code>${escapeHtml(time)}</code></td>
          <td><span class="ip-tag">${ip}</span></td>
          <td>${attack}</td>
          <td>
            <div class="prob-cell">
              <div class="prob-bar">
                <div class="prob-fill ${fillTier}" style="width: ${probPct.toFixed(1)}%"></div>
              </div>
              <span>${probPct.toFixed(1)}%</span>
            </div>
          </td>
          <td><span class="decision-badge ${decisionClass(action)}">${action}</span></td>
        </tr>`;
    })
    .join("");
}

async function releaseIP(ip, buttonEl) {
  if (buttonEl) buttonEl.disabled = true;
  try {
    const res = await fetch(`${apiBase}/quarantine/${encodeURIComponent(ip)}`, {
      method: "DELETE",
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    showToast(`IP ${ip} liberada de cuarentena`);
    await refreshAll();
  } catch (err) {
    showToast(`No se pudo liberar ${ip}: ${err.message}`, true);
    if (buttonEl) buttonEl.disabled = false;
  }
}

async function refreshAll() {
  try {
    let healthRes = await fetch(`${apiBase}/health`);
    if (healthRes.status === 404 && apiBase === "") {
      apiBase = fallbackApiBase();
      healthRes = await fetch(`${apiBase}/health`);
    }

    const [qRes, auditRes] = await Promise.all([
      fetch(`${apiBase}/quarantine`),
      fetch(`${apiBase}/audit?limit=25`),
    ]);

    if (!healthRes.ok || !qRes.ok || !auditRes.ok) {
      throw new Error("Respuesta no válida del servidor");
    }

    const [health, qData, auditData] = await Promise.all([
      healthRes.json(),
      qRes.json(),
      auditRes.json(),
    ]);

    setConnectionStatus(true);

    const mode = String(health.mode || "shadow").toLowerCase();
    els.modeBadge.textContent = `MODO: ${mode.toUpperCase()}`;
    els.modeBadge.className = `mode-badge ${mode === "active" ? "mode-active" : "mode-shadow"}`;

    const qCount = Number(qData.count || 0);
    els.qCount.textContent = qCount;
    els.kpiQuarantine.textContent = qCount;
    els.kpiQuarantineChip.textContent = qCount > 0 ? "Activas" : "Limpio";
    els.kpiQuarantineChip.className = `kpi-chip ${qCount > 0 ? "chip-danger" : "chip-ok"}`;
    els.kpiFwBackend.textContent = `Backend: ${health.firewall_backend || "--"}`;

    const events = Array.isArray(auditData.events) ? auditData.events : [];
    const blockedEvents = events.filter((e) =>
      String(e.action || "").toUpperCase().includes("BLOCK")
    ).length;
    const blockRate = events.length ? ((blockedEvents / events.length) * 100).toFixed(0) : "0";

    els.kpiAuditTotal.textContent = events.length;
    els.kpiBlockedRate.textContent = `${blockRate}% bloqueo`;
    els.kpiLastSync.textContent = `Última sincronización: ${new Date().toLocaleTimeString()}`;

    const loadedCount =
      (health.binary_loaded ? 1 : 0) + (health.multiclass_loaded ? 1 : 0);
    els.kpiModels.textContent = `${loadedCount}/2`;
    els.kpiModelsChip.textContent = loadedCount === 2 ? "Operativos" : "Parcial";
    els.kpiModelsChip.className = `kpi-chip ${loadedCount === 2 ? "chip-ok" : "chip-warn"}`;
    els.kpiFeatures.textContent = `Variables: ${health.features_count ?? "--"}`;

    const threshold =
      typeof health.alert_threshold === "number"
        ? `${(health.alert_threshold * 100).toFixed(0)}%`
        : "--";
    els.kpiThreshold.textContent = threshold;

    state.lastQuarantine = Array.isArray(qData.blocked_ips) ? qData.blocked_ips : [];
    state.lastAudit = events;

    renderQuarantine();
    renderAudit();
  } catch {
    setConnectionStatus(false);
  }
}

els.qSearch.addEventListener("input", (e) => {
  state.quarantineQuery = e.target.value;
  renderQuarantine();
});

els.qBody.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-release-ip]");
  if (!btn) return;
  releaseIP(btn.dataset.releaseIp, btn);
});

document.querySelectorAll(".filter-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.auditFilter = btn.dataset.filter;
    renderAudit();
  });
});

els.pollingBtn.addEventListener("click", () => {
  state.pollingEnabled = !state.pollingEnabled;
  els.pollingState.textContent = state.pollingEnabled ? "ON" : "OFF";
  if (state.pollingEnabled) refreshAll();
});

els.refreshBtn.addEventListener("click", refreshAll);

refreshAll();
setInterval(() => {
  if (state.pollingEnabled) refreshAll();
}, 2000);
