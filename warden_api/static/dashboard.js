const state = {
  currentSessionId: "",
  ws: null,
  lastTaintId: null,
  autoRefreshInterval: null,
  wsPaused: false,
  sessions: [],
};

const els = {
  sessionIdInput: document.getElementById("sessionIdInput"),
  sessionSelector: document.getElementById("sessionSelector"),
  seedSessionsInput: document.getElementById("seedSessionsInput"),
  loadTelemetryBtn: document.getElementById("loadTelemetryBtn"),
  seedDemoBtn: document.getElementById("seedDemoBtn"),
  refreshSessionsBtn: document.getElementById("refreshSessionsBtn"),
  themeToggleBtn: document.getElementById("themeToggleBtn"),
  autoRefreshToggle: document.getElementById("autoRefreshToggle"),
  connectWsBtn: document.getElementById("connectWsBtn"),
  pauseWsBtn: document.getElementById("pauseWsBtn"),
  disconnectWsBtn: document.getElementById("disconnectWsBtn"),
  clearLogBtn: document.getElementById("clearLogBtn"),
  exportAlertsBtn: document.getElementById("exportAlertsBtn"),
  exportLedgerBtn: document.getElementById("exportLedgerBtn"),
  metricAlerts: document.getElementById("metricAlerts"),
  metricCritical: document.getElementById("metricCritical"),
  metricTools: document.getElementById("metricTools"),
  metricLedger: document.getElementById("metricLedger"),
  alertsBody: document.getElementById("alertsBody"),
  ledgerBody: document.getElementById("ledgerBody"),
  streamLog: document.getElementById("streamLog"),
  ledgerChart: document.getElementById("ledgerChart"),
  pulseIndicator: document.getElementById("pulseIndicator"),
};

function addLog(message) {
  if (state.wsPaused) return;
  const li = document.createElement("li");
  li.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
  els.streamLog.prepend(li);
  if (els.streamLog.children.length > 100) {
    els.streamLog.removeChild(els.streamLog.lastChild);
  }
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`${res.status} ${detail}`);
  }
  return res.json();
}

function renderAlerts(alerts) {
  els.alertsBody.innerHTML = "";
  for (const a of alerts.slice().reverse().slice(0, 30)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="${a.severity === "CRITICAL" ? "critical" : ""}">${a.severity}</td>
      <td>${a.event}</td>
      <td>${a.session_id ?? "—"}</td>
      <td>${new Date(a.created_at).toLocaleString()}</td>
    `;
    els.alertsBody.appendChild(tr);
  }
  els.metricAlerts.textContent = String(alerts.length);
  els.metricCritical.textContent = String(alerts.filter((a) => a.severity === "CRITICAL").length);
}

function renderLedger(entries) {
  els.ledgerBody.innerHTML = "";
  for (const e of entries.slice().reverse().slice(0, 50)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${e.sequence_num}</td>
      <td>${e.entry_type}</td>
      <td>${e.verdict ?? "—"}</td>
      <td>${e.source_uri}</td>
      <td>${new Date(e.timestamp).toLocaleString()}</td>
    `;
    els.ledgerBody.appendChild(tr);
  }
  els.metricLedger.textContent = String(entries.length);
  drawChart(entries);
}

function drawChart(entries) {
  const ctx = els.ledgerChart.getContext("2d");
  if (!ctx) return;

  ctx.clearRect(0, 0, els.ledgerChart.width, els.ledgerChart.height);
  const counts = entries.reduce((acc, e) => {
    acc[e.entry_type] = (acc[e.entry_type] || 0) + 1;
    return acc;
  }, {});

  const labels = Object.keys(counts);
  const values = Object.values(counts);
  if (!labels.length) return;

  const max = Math.max(...values, 1);
  const barWidth = Math.floor((els.ledgerChart.width - 40) / labels.length);

  labels.forEach((label, i) => {
    const value = counts[label];
    const h = Math.floor((value / max) * (els.ledgerChart.height - 60));
    const x = 20 + i * barWidth;
    const y = els.ledgerChart.height - h - 30;

    ctx.fillStyle = "#5bd4b8";
    ctx.fillRect(x, y, barWidth - 10, h);

    ctx.fillStyle = "#e6f3ef";
    ctx.font = "12px sans-serif";
    ctx.fillText(String(value), x + 8, y - 8);
    ctx.fillText(label.slice(0, 10), x + 4, els.ledgerChart.height - 10);
  });
}

async function refreshTools() {
  const tools = await api("/v1/registry/tools");
  els.metricTools.textContent = String(tools.length);
}

async function refreshAlerts() {
  const alerts = await api("/v1/alerts");
  renderAlerts(alerts);
}

async function loadTelemetry() {
  const sessionId = els.sessionIdInput.value.trim();
  if (!sessionId) {
    addLog("Enter a session id first.");
    return;
  }
  state.currentSessionId = sessionId;
  const ledger = await api(`/v1/ledger/${sessionId}`);
  renderLedger(ledger);
  const verify = await api(`/v1/ledger/${sessionId}/verify`);
  addLog(`Ledger verify: ${verify.chain_valid ? "VALID" : "INVALID"}`);
}

async function createDemoEventSet() {
  const count = Number(els.seedSessionsInput.value || 1);
  const seeded = await api("/v1/demo/seed", {
    method: "POST",
    body: JSON.stringify({ sessions: count }),
  });

  const latest = seeded.sessions_created[seeded.sessions_created.length - 1];
  if (latest) {
    state.currentSessionId = latest;
    els.sessionIdInput.value = latest;
  }

  addLog(`Seeded ${seeded.sessions_created.length} session(s) via server mock generator.`);
  await refreshAlerts();
  await refreshTools();
  await loadTelemetry();
}

function connectStream() {
  const sessionId = els.sessionIdInput.value.trim() || state.currentSessionId;
  if (!sessionId) {
    addLog("Set a session id before connecting stream.");
    return;
  }

  if (state.ws) {
    state.ws.close();
  }

  const scheme = window.location.protocol === "https:" ? "wss" : "ws";
  state.ws = new WebSocket(`${scheme}://${window.location.host}/v1/stream/${sessionId}`);
  state.wsPaused = false;

  state.ws.onopen = () => {
    addLog(`WebSocket connected to session ${sessionId}`);
    els.connectWsBtn.disabled = true;
    els.pauseWsBtn.disabled = false;
    els.disconnectWsBtn.disabled = false;
  };
  state.ws.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data);
      addLog(`${msg.event}`);
    } catch {
      addLog(event.data);
    }
  };
  state.ws.onclose = () => {
    addLog("WebSocket disconnected");
    els.connectWsBtn.disabled = false;
    els.pauseWsBtn.disabled = true;
    els.disconnectWsBtn.disabled = true;
  };
}

function pauseStream() {
  state.wsPaused = !state.wsPaused;
  els.pauseWsBtn.textContent = state.wsPaused ? "▶️ Resume" : "⏸️ Pause";
  addLog(state.wsPaused ? "Stream paused" : "Stream resumed");
}

function disconnectStream() {
  if (state.ws) {
    state.ws.close();
    state.ws = null;
  }
}

function clearLog() {
  els.streamLog.innerHTML = "";
  addLog("Log cleared");
}

function toggleTheme() {
  document.body.classList.toggle("light-theme");
  localStorage.setItem("theme", document.body.classList.contains("light-theme") ? "light" : "dark");
}

function toggleAutoRefresh() {
  if (els.autoRefreshToggle.checked) {
    state.autoRefreshInterval = setInterval(async () => {
      await refreshAlerts();
      await refreshTools();
      await refreshSessions();
    }, 5000);
    addLog("Auto-refresh enabled (5s interval)");
  } else {
    if (state.autoRefreshInterval) {
      clearInterval(state.autoRefreshInterval);
      state.autoRefreshInterval = null;
    }
    addLog("Auto-refresh disabled");
  }
}

async function refreshSessions() {
  try {
    const alerts = await api("/v1/alerts");
    const sessionIds = new Set(alerts.map((a) => a.session_id).filter(Boolean));
    state.sessions = Array.from(sessionIds);
    
    els.sessionSelector.innerHTML = '<option value="">-- Select Session --</option>';
    state.sessions.forEach((sid) => {
      const opt = document.createElement("option");
      opt.value = sid;
      opt.textContent = sid.slice(0, 8) + "...";
      if (sid === state.currentSessionId) opt.selected = true;
      els.sessionSelector.appendChild(opt);
    });
  } catch (e) {
    addLog(String(e));
  }
}

function exportToCSV(data, filename) {
  if (!data.length) return;
  const headers = Object.keys(data[0]);
  const csv = [
    headers.join(","),
    ...data.map((row) => headers.map((h) => JSON.stringify(row[h] ?? "")).join(",")),
  ].join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function exportToJSON(data, filename) {
  const json = JSON.stringify(data, null, 2);
  const blob = new Blob([json], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

els.themeToggleBtn.addEventListener("click", toggleTheme);
els.autoRefreshToggle.addEventListener("change", toggleAutoRefresh);
els.refreshSessionsBtn.addEventListener("click", () => refreshSessions().catch((e) => addLog(String(e))));
els.sessionSelector.addEventListener("change", () => {
  const sid = els.sessionSelector.value;
  if (sid) {
    els.sessionIdInput.value = sid;
    state.currentSessionId = sid;
  }
});
els.exportAlertsBtn.addEventListener("click", async () => {
  const alerts = await api("/v1/alerts");
  exportToJSON(alerts, "warden-alerts.json");
  addLog("Exported alerts to JSON");
});
els.exportLedgerBtn.addEventListener("click", async () => {
  if (!state.currentSessionId) {
    addLog("Select a session first");
    return;
  }
  const ledger = await api(`/v1/ledger/${state.currentSessionId}`);
  exportToCSV(ledger, `warden-ledger-${state.currentSessionId.slice(0, 8)}.csv`);
  addLog("Exported ledger to CSV");
});
els.loadTelemetryBtn.addEventListener("click", () => loadTelemetry().catch((e) => addLog(String(e))));
els.seedDemoBtn.addEventListener("click", () => createDemoEventSet().catch((e) => addLog(String(e))));
els.connectWsBtn.addEventListener("click", connectStream);
els.pauseWsBtn.addEventListener("click", pauseStream);
els.disconnectWsBtn.addEventListener("click", disconnectStream);
els.clearLogBtn.addEventListener("click", clearLog);

const savedTheme = localStorage.getItem("theme");
if (savedTheme === "light") {
  document.body.classList.add("light-theme");
}

// Floating particles for 3D depth effect
function initParticles() {
  const canvas = document.getElementById("particles");
  if (!canvas) return;
  
  const ctx = canvas.getContext("2d");
  canvas.width = window.innerWidth;
  canvas.height = window.innerHeight;
  
  const particles = [];
  const particleCount = 50;
  
  class Particle {
    constructor() {
      this.reset();
    }
    
    reset() {
      this.x = Math.random() * canvas.width;
      this.y = Math.random() * canvas.height;
      this.z = Math.random() * 1000;
      this.vx = (Math.random() - 0.5) * 0.5;
      this.vy = (Math.random() - 0.5) * 0.5;
      this.vz = Math.random() * 2 + 1;
      this.size = Math.random() * 2 + 1;
      this.opacity = Math.random() * 0.5 + 0.2;
    }
    
    update() {
      this.x += this.vx;
      this.y += this.vy;
      this.z -= this.vz;
      
      if (this.z <= 0 || this.x < 0 || this.x > canvas.width || this.y < 0 || this.y > canvas.height) {
        this.reset();
        this.z = 1000;
      }
    }
    
    draw() {
      const scale = 1000 / (1000 + this.z);
      const x = (this.x - canvas.width / 2) * scale + canvas.width / 2;
      const y = (this.y - canvas.height / 2) * scale + canvas.height / 2;
      const size = this.size * scale;
      
      ctx.beginPath();
      ctx.arc(x, y, size, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(91, 212, 184, ${this.opacity * scale})`;
      ctx.fill();
      
      // Draw connection lines to nearby particles
      particles.forEach(other => {
        if (other === this) return;
        const otherScale = 1000 / (1000 + other.z);
        const ox = (other.x - canvas.width / 2) * otherScale + canvas.width / 2;
        const oy = (other.y - canvas.height / 2) * otherScale + canvas.height / 2;
        const dist = Math.hypot(x - ox, y - oy);
        
        if (dist < 150) {
          ctx.beginPath();
          ctx.moveTo(x, y);
          ctx.lineTo(ox, oy);
          ctx.strokeStyle = `rgba(91, 212, 184, ${0.1 * (1 - dist / 150) * scale})`;
          ctx.lineWidth = 0.5;
          ctx.stroke();
        }
      });
    }
  }
  
  for (let i = 0; i < particleCount; i++) {
    particles.push(new Particle());
  }
  
  function animate() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    particles.forEach(p => {
      p.update();
      p.draw();
    });
    requestAnimationFrame(animate);
  }
  
  animate();
  
  window.addEventListener("resize", () => {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
  });
}

initParticles();
Promise.all([refreshAlerts(), refreshTools(), refreshSessions()]).catch((e) => addLog(String(e)));
