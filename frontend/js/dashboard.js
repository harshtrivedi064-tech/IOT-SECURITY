const API = "";

const state = {
  stats: null,
  events: [],
  selectedEvent: null,
  ws: null,
};

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(message, type = "info") {
  const stack = document.getElementById("toast-stack");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function formatTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 19);
  return d.toISOString().replace("T", " ").slice(0, 19);
}

function riskColor(score) {
  if (score >= 80) return "#b3261e";
  if (score >= 60) return "#c25a12";
  if (score >= 35) return "#d9930d";
  return "#2b5c8a";
}

async function fetchJson(url, options = {}) {
  const res = await fetch(`${API}${url}`, options);
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return res.json();
}

function renderKPIs(stats) {
  document.getElementById("kpi-total").textContent = stats.total_events ?? 0;
  document.getElementById("kpi-unique-ips").textContent = stats.unique_source_ips ?? 0;
  document.getElementById("kpi-crit-high").textContent = (stats.critical ?? 0) + (stats.high ?? 0);
  document.getElementById("kpi-critical").textContent = stats.critical ?? 0;
  document.getElementById("kpi-high").textContent = stats.high ?? 0;
  document.getElementById("kpi-open-alerts").textContent = stats.open_alerts ?? 0;
  document.getElementById("kpi-resolved-alerts").textContent = stats.resolved_alerts ?? 0;
  document.getElementById("kpi-blocked-ips").textContent = stats.blocked_ips ?? 0;
  document.getElementById("kpi-avg-risk").textContent = `${stats.avg_risk_score ?? 0}/100`;
  document.getElementById("kpi-avg-conf").textContent = `${((stats.avg_confidence ?? 0) * 100).toFixed(1)}%`;
}

function renderSensors(honeypot) {
  const grid = document.getElementById("sensor-grid");
  const badge = document.getElementById("sensor-summary-badge");
  if (!honeypot || !honeypot.sensors) return;

  badge.textContent = `${honeypot.active_sensors} / ${honeypot.total_sensors} sensors up`;
  badge.className = `badge ${honeypot.active_sensors > 0 ? "badge-resolved" : "badge-false_positive"}`;

  grid.innerHTML = honeypot.sensors
    .map((s) => {
      const statusBadge = s.running
        ? `<span class="badge badge-resolved">Listening</span>`
        : `<span class="badge badge-false_positive">Stopped</span>`;
      const errLine = s.error
        ? `<div style="font-size:11px;color:#b3261e;">${esc(s.error)}</div>`
        : "";
      return `
        <div class="sensor-tile">
          <div class="sensor-top">
            <span class="sensor-name">${esc(s.name)}</span>
            ${statusBadge}
          </div>
          <div class="sensor-meta mono">
            <span>${esc(s.protocol.toUpperCase())} · :${s.port}</span>
            <span>${s.connections_count} captures</span>
          </div>
          ${errLine}
        </div>
      `;
    })
    .join("");
}

function renderDistributions(stats) {
  const dist = document.getElementById("attack-dist");
  const list = stats.attack_types || [];
  const total = Math.max(1, stats.total_events || 1);

  if (!list.length) {
    dist.innerHTML = `<div class="empty-state">No attack classifications recorded yet.</div>`;
  } else {
    dist.innerHTML = list
      .map((item) => {
        const pct = Math.round((item.count / total) * 100);
        return `
          <div class="dist-item">
            <div class="dist-row">
              <span>${esc(item.attack_type.replace(/_/g, " "))}</span>
              <span class="mono">${item.count} (${pct}%)</span>
            </div>
            <div class="dist-track">
              <div class="dist-fill" style="width:${pct}%"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  const protoChips = document.getElementById("protocol-chips");
  const protocols = stats.protocols || [];
  protoChips.innerHTML = protocols.length
    ? protocols.map((p) => `<span class="ioc-chip">${esc(p.protocol.toUpperCase())}: ${p.count}</span>`).join("")
    : `<span style="color:var(--text-muted);font-size:12px;">No protocol data</span>`;
}

function renderTimelineChart(timeline) {
  const canvas = document.getElementById("timeline-chart");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const rect = canvas.parentElement.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(320, rect.width);
  const height = 220;

  canvas.width = width * dpr;
  canvas.height = height * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const buckets = timeline && timeline.length ? timeline : [{ bucket: "Now", total: 0, high_severity: 0 }];
  const padL = 38;
  const padR = 16;
  const padT = 18;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxVal = Math.max(4, ...buckets.map((b) => b.total || 0));

  // Gridlines
  ctx.strokeStyle = "rgba(23, 33, 43, 0.14)";
  ctx.fillStyle = "#6b7782";
  ctx.font = "11px monospace";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    const val = Math.round(maxVal * (1 - i / 4));
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(width - padR, y);
    ctx.stroke();
    ctx.fillText(String(val), 6, y + 4);
  }

  const slot = plotW / buckets.length;
  const barW = Math.max(10, Math.min(34, slot * 0.56));

  buckets.forEach((b, idx) => {
    const x = padL + idx * slot + (slot - barW) / 2;
    const totalH = ((b.total || 0) / maxVal) * plotH;
    const highH = ((b.high_severity || 0) / maxVal) * plotH;

    // Total bar
    ctx.fillStyle = "rgba(43, 92, 138, 0.6)";
    ctx.fillRect(x, padT + plotH - totalH, barW, totalH);

    // High/critical overlay
    if (highH > 0) {
      ctx.fillStyle = "rgba(179, 38, 30, 0.85)";
      ctx.fillRect(x, padT + plotH - highH, barW, highH);
    }

    // Label (show sparse labels if crowded)
    if (buckets.length <= 10 || idx % Math.ceil(buckets.length / 7) === 0) {
      ctx.fillStyle = "#46535f";
      ctx.font = "10px monospace";
      const label = (b.bucket || "").slice(11, 16) || b.bucket;
      ctx.fillText(label, x - 2, height - 12);
    }
  });
}

function renderLiveEvents(events, flashIds = new Set()) {
  const tbody = document.getElementById("live-events-tbody");
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No events recorded yet. Probe a sensor or ingest an event!</td></tr>`;
    return;
  }

  tbody.innerHTML = events
    .slice(0, 20)
    .map((ev) => {
      const risk = ev.risk_score ?? 0;
      const cls = flashIds.has(ev.id) ? "clickable new-flash" : "clickable";
      return `
        <tr class="${cls}" data-event-id="${ev.id}">
          <td class="mono">#${ev.id}</td>
          <td class="mono" style="font-size:12px;color:var(--text-secondary);">${esc(formatTime(ev.timestamp))}</td>
          <td class="mono">${esc(ev.source_ip)} ${ev.is_blocked ? '<span class="badge badge-critical">BLOCKED</span>' : ""}</td>
          <td><span class="badge badge-neutral">${esc((ev.protocol || "unknown").toUpperCase())}</span></td>
          <td>${esc((ev.attack_type || "").replace(/_/g, " "))} <span class="mono" style="font-size:11px;color:var(--text-muted);">${Math.round((ev.confidence || 0) * 100)}%</span></td>
          <td>
            <div class="risk-meter">
              <div class="risk-bar"><div class="risk-fill" style="width:${risk}%;background:${riskColor(risk)}"></div></div>
              <span class="badge badge-${esc(ev.severity)}">${risk}</span>
            </div>
          </td>
          <td class="mono">${esc(ev.mitre_technique || "—")}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-event-id]").forEach((row) => {
    row.addEventListener("click", () => openEventDrawer(Number(row.dataset.eventId)));
  });
}

function renderTopAttackers(attackers) {
  const tbody = document.getElementById("top-attackers-tbody");
  if (!attackers || !attackers.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-state">No attackers recorded yet.</td></tr>`;
    return;
  }

  tbody.innerHTML = attackers
    .map((a) => {
      const actionBtn = a.is_blocked
        ? `<button class="btn btn-sm" data-unblock-ip="${esc(a.source_ip)}">Unblock</button>`
        : `<button class="btn btn-danger btn-sm" data-block-ip="${esc(a.source_ip)}" data-risk="${a.max_risk}">Block IP</button>`;
      return `
        <tr>
          <td>
            <div class="mono">${esc(a.source_ip)}</div>
            <div style="font-size:11px;color:var(--text-muted);">${esc((a.attack_types || []).join(", "))}</div>
          </td>
          <td class="mono">${a.event_count}</td>
          <td><span class="badge badge-${a.max_risk >= 80 ? "critical" : a.max_risk >= 60 ? "high" : "medium"}">${a.max_risk}/100</span></td>
          <td>${actionBtn}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("[data-block-ip]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const ip = btn.dataset.blockIp;
      const risk = Number(btn.dataset.risk || 80);
      await fetchJson("/api/blocklist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, reason: "Blocked from SOC top threat actors panel", risk_score: risk }),
      });
      toast(`Blocked ${ip}`, "success");
      await loadDashboard();
    });
  });

  tbody.querySelectorAll("[data-unblock-ip]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const ip = btn.dataset.unblockIp;
      await fetchJson(`/api/blocklist/${encodeURIComponent(ip)}`, { method: "DELETE" });
      toast(`Unblocked ${ip}`, "info");
      await loadDashboard();
    });
  });
}

async function openEventDrawer(eventId) {
  const report = await fetchJson(`/api/reports/${eventId}`);
  state.selectedEvent = report;

  document.getElementById("drawer-title").textContent = `Incident #${report.id} — ${(report.attack_type || "").replace(/_/g, " ").toUpperCase()}`;
  document.getElementById("drawer-subtitle").textContent = `${report.source_ip} · ${formatTime(report.timestamp)} UTC`;
  document.getElementById("btn-drawer-report").href = `/reports.html?id=${report.id}`;

  const blockBtn = document.getElementById("btn-drawer-block");
  blockBtn.textContent = report.is_blocked ? "Unblock Source IP" : "Block Source IP";
  blockBtn.className = report.is_blocked ? "btn btn-sm" : "btn btn-danger btn-sm";

  const iocs = report.iocs || {};
  const iocChips = [
    ...(iocs.urls || []).map((u) => `URL: ${u}`),
    ...(iocs.ips || []).map((i) => `IP: ${i}`),
    ...(iocs.hashes || []).map((h) => `HASH: ${h}`),
    ...(iocs.malware_families || []).map((m) => `FAMILY: ${m}`),
  ];

  const mlInfo = report.ml_breakdown?.ml || {};
  const riskInfo = report.ml_breakdown?.risk || {};

  document.getElementById("drawer-body").innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-${esc(report.severity)}">${esc(report.severity)} (${report.risk_score}/100)</span>
      <span class="badge badge-neutral">${esc((report.protocol || "").toUpperCase())} :${report.destination_port || 0}</span>
      <span class="badge badge-neutral">${esc(report.mitre?.technique_id || report.mitre_technique)} · ${esc(report.mitre?.tactic || report.tactic)}</span>
    </div>

    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Threat Summary</div>
      <p style="color:var(--text-primary);">${esc(report.summary)}</p>
    </div>

    ${report.shell_command ? `
    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Captured Shell / Exploit Command</div>
      <div class="code-block">${esc(report.shell_command)}</div>
    </div>` : ""}

    ${report.payload_url ? `
    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Payload Staging URL</div>
      <div class="code-block">${esc(report.payload_url)}</div>
    </div>` : ""}

    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Extracted Indicators of Compromise</div>
      <div class="ioc-chips">
        ${iocChips.length ? iocChips.map((c) => `<span class="ioc-chip">${esc(c)}</span>`).join("") : `<span style="color:var(--text-muted);font-size:12px;">Source IP only (${esc(report.source_ip)})</span>`}
      </div>
    </div>

    <div>
      <div class="kpi-label" style="margin-bottom:6px;">ML &amp; Risk Breakdown</div>
      <div class="code-block">${esc(JSON.stringify({ confidence: report.confidence, probabilities: mlInfo.probabilities || {}, risk_factors: riskInfo }, null, 2))}</div>
    </div>

    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Recommended Containment</div>
      <ul style="padding-left:18px;color:var(--text-secondary);">
        ${(report.recommended_actions || []).map((a) => `<li>${esc(a)}</li>`).join("")}
      </ul>
    </div>
  `;

  document.getElementById("event-drawer-backdrop").classList.add("open");
}

async function loadDashboard(flashIds = new Set()) {
  try {
    const [stats, events] = await Promise.all([
      fetchJson("/api/stats"),
      fetchJson("/api/alerts?limit=25"),
    ]);
    state.stats = stats;
    state.events = events;
    renderKPIs(stats);
    renderSensors(stats.honeypot);
    renderDistributions(stats);
    renderTimelineChart(stats.timeline);
    renderLiveEvents(events, flashIds);
    renderTopAttackers(stats.top_attackers);
  } catch (err) {
    toast(`Failed to load dashboard: ${err.message}`, "error");
  }
}

let reloadTimer = null;
const pendingFlash = new Set();
function scheduleReload(eventId) {
  // Coalesce bursts (simulations, scans) into a single dashboard refresh.
  pendingFlash.add(eventId);
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(async () => {
    const ids = new Set(pendingFlash);
    pendingFlash.clear();
    await loadDashboard(ids);
  }, 350);
}

async function setupSimulator() {
  const select = document.getElementById("sim-scenario");
  const button = document.getElementById("btn-simulate");
  const progress = document.getElementById("sim-progress");
  try {
    const scenarios = await fetchJson("/api/demo/scenarios");
    select.innerHTML = scenarios.map((s) => `<option value="${esc(s.id)}" title="${esc(s.description)}">${esc(s.title)}</option>`).join("");
  } catch (_) { return; }

  async function poll() {
    const st = await fetchJson("/api/demo/status");
    progress.textContent = st.running ? `${st.progress}/${st.total} events` : "";
    button.disabled = st.running;
    if (st.running) setTimeout(poll, 700);
  }

  button.addEventListener("click", async () => {
    try {
      const res = await fetchJson(`/api/demo/simulate?scenario=${encodeURIComponent(select.value)}`, { method: "POST" });
      toast(`Simulation started: ${res.title} (${res.steps} events)`, "info");
      button.disabled = true;
      poll();
    } catch (err) {
      toast(`Simulation failed: ${err.message}`, "error");
    }
  });
  poll();
}

function connectWebSocket() {
  const pill = document.getElementById("ws-status");
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/api/ws/events`);
  state.ws = ws;

  ws.onopen = () => {
    pill.classList.add("online");
    pill.querySelector("span:last-child").textContent = "Receiving live";
  };

  ws.onmessage = async (msg) => {
    try {
      const payload = JSON.parse(msg.data);
      if (payload.type === "new_event" && payload.event) {
        toast(`New ${payload.event.severity.toUpperCase()} event from ${payload.event.source_ip} (${payload.event.attack_type})`, payload.event.risk_score >= 60 ? "error" : "info");
        scheduleReload(payload.event.id);
      } else if (payload.type === "auto_block") {
        toast(`Auto-contained ${payload.ip} (risk ${payload.risk_score}) for ${payload.hours}h`, "success");
      }
    } catch (_) {}
  };

  ws.onclose = () => {
    pill.classList.remove("online");
    pill.querySelector("span:last-child").textContent = "Reconnecting";
    setTimeout(connectWebSocket, 3000);
  };
}

function setupControls() {
  document.getElementById("btn-refresh").addEventListener("click", () => loadDashboard());
  document.getElementById("btn-close-drawer").addEventListener("click", () => {
    document.getElementById("event-drawer-backdrop").classList.remove("open");
  });

  document.getElementById("btn-drawer-block").addEventListener("click", async () => {
    if (!state.selectedEvent) return;
    const ev = state.selectedEvent;
    if (ev.is_blocked) {
      await fetchJson(`/api/blocklist/${encodeURIComponent(ev.source_ip)}`, { method: "DELETE" });
      toast(`Unblocked ${ev.source_ip}`, "info");
    } else {
      await fetchJson("/api/blocklist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: ev.source_ip, reason: `Incident #${ev.id}: ${ev.attack_type}`, risk_score: ev.risk_score }),
      });
      toast(`Blocked ${ev.source_ip}`, "success");
    }
    await openEventDrawer(ev.id);
    await loadDashboard();
  });

  document.getElementById("btn-sensors-start").addEventListener("click", async () => {
    const status = await fetchJson("/api/honeypot/start", { method: "POST" });
    renderSensors(status);
    toast("Honeypot sensors started", "success");
  });

  document.getElementById("btn-sensors-stop").addEventListener("click", async () => {
    const status = await fetchJson("/api/honeypot/stop", { method: "POST" });
    renderSensors(status);
    toast("Honeypot sensors stopped", "info");
  });

  // Modals
  document.getElementById("btn-open-ingest").addEventListener("click", () => {
    document.getElementById("ingest-modal-backdrop").classList.add("open");
  });
  document.getElementById("btn-open-probe").addEventListener("click", () => {
    document.getElementById("probe-modal-backdrop").classList.add("open");
  });
  document.querySelectorAll("[data-close-modal]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById(btn.dataset.closeModal).classList.remove("open");
    });
  });

  document.getElementById("ingest-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = {
      source_ip: fd.get("source_ip"),
      protocol: fd.get("protocol"),
      event_type: fd.get("event_type"),
      username: fd.get("username"),
      failed_logins: Number(fd.get("failed_logins") || 0),
      unique_ports: Number(fd.get("unique_ports") || 1),
      shell_command: fd.get("shell_command") || "",
      payload_url: fd.get("payload_url") || "",
    };
    const res = await fetchJson("/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    document.getElementById("ingest-modal-backdrop").classList.remove("open");
    toast(`Ingested Event #${res.id}: ${res.attack_type} (risk ${res.risk_score})`, "success");
    await loadDashboard(new Set([res.id]));
  });

  document.getElementById("probe-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const outBox = document.getElementById("probe-result");
    outBox.style.display = "block";
    outBox.textContent = "Connecting via TCP socket to live honeypot...";
    try {
      const res = await fetchJson("/api/honeypot/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          protocol: fd.get("protocol"),
          username: fd.get("username"),
          password: fd.get("password"),
          path: fd.get("path"),
          command: fd.get("command"),
        }),
      });
      outBox.textContent = JSON.stringify(res, null, 2);
      toast(`Live ${res.protocol.toUpperCase()} honeypot captured probe!`, "success");
      await loadDashboard();
    } catch (err) {
      outBox.textContent = `Probe failed: ${err.message}`;
      toast(`Probe failed: ${err.message}`, "error");
    }
  });

  document.getElementById("jsonl-upload").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const content = await file.text();
    const res = await fetchJson("/api/ingest/jsonl", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename: file.name, content }),
    });
    toast(`Imported ${res.ingested} event(s) from ${file.name}`, "success");
    e.target.value = "";
    await loadDashboard();
  });

  window.addEventListener("resize", () => {
    if (state.stats) renderTimelineChart(state.stats.timeline);
  });
}

setupControls();
loadDashboard();
connectWebSocket();
setupSimulator();
