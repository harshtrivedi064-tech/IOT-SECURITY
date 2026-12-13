const state = {
  alerts: [],
  selectedIds: new Set(),
  activeAlert: null,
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
  setTimeout(() => el.remove(), 4000);
}

function formatTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso.slice(0, 19) : d.toISOString().replace("T", " ").slice(0, 19);
}

async function fetchJson(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return res.json();
}

function buildFilterQuery() {
  const params = new URLSearchParams({ limit: "200" });
  const search = document.getElementById("filter-search").value.trim();
  const severity = document.getElementById("filter-severity").value;
  const status = document.getElementById("filter-status").value;
  const attack = document.getElementById("filter-attack").value;
  const protocol = document.getElementById("filter-protocol").value;

  if (search) params.set("search", search);
  if (severity) params.set("severity", severity);
  if (status) params.set("status", status);
  if (attack) params.set("attack_type", attack);
  if (protocol) params.set("protocol", protocol);
  return params.toString();
}

function renderAlerts() {
  const tbody = document.getElementById("alerts-tbody");
  if (!state.alerts.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="empty-state">No alerts match the current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.alerts
    .map((a) => {
      const checked = state.selectedIds.has(a.alert_id) ? "checked" : "";
      return `
        <tr class="clickable" data-alert-id="${a.alert_id}">
          <td onclick="event.stopPropagation()">
            <input type="checkbox" class="alert-chk" data-chk-id="${a.alert_id}" ${checked} />
          </td>
          <td class="mono">#${a.alert_id} <span style="color:var(--text-muted);font-size:11px;">(ev #${a.event_id})</span></td>
          <td class="mono" style="font-size:12px;color:var(--text-secondary);">${esc(formatTime(a.timestamp))}</td>
          <td class="mono">${esc(a.source_ip)} ${a.is_blocked ? '<span class="badge badge-critical">BLOCKED</span>' : ""}</td>
          <td><span class="badge badge-neutral">${esc((a.protocol || "unknown").toUpperCase())}</span></td>
          <td>${esc((a.attack_type || "").replace(/_/g, " "))}</td>
          <td><span class="badge badge-${esc(a.severity)}">${a.risk_score} · ${esc(a.severity)}</span></td>
          <td class="mono">${esc(a.mitre_technique || "—")}</td>
          <td><span class="badge badge-${esc(a.status)}">${esc(a.status)}</span></td>
          <td style="color:var(--text-secondary);">${esc(a.assigned_to || "unassigned")}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-alert-id]").forEach((tr) => {
    tr.addEventListener("click", () => openTriageDrawer(Number(tr.dataset.alertId)));
  });

  tbody.querySelectorAll(".alert-chk").forEach((chk) => {
    chk.addEventListener("change", () => {
      const id = Number(chk.dataset.chkId);
      if (chk.checked) state.selectedIds.add(id);
      else state.selectedIds.delete(id);
    });
  });
}

function renderBlocklist(rows) {
  document.getElementById("blocklist-count").textContent = `${rows.length} active`;
  const tbody = document.getElementById("blocklist-tbody");
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No active IP blocks.</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .map(
      (b) => `
      <tr>
        <td class="mono">${esc(b.ip)}</td>
        <td><span class="badge badge-${b.risk_score >= 80 ? "critical" : "high"}">${b.risk_score}/100</span></td>
        <td>${esc(b.reason)}</td>
        <td>${esc(b.blocked_by)}</td>
        <td class="mono" style="font-size:12px;color:var(--text-secondary);">${esc(formatTime(b.blocked_at))}</td>
        <td><button class="btn btn-sm" data-unblock="${esc(b.ip)}">Unblock</button></td>
      </tr>
    `
    )
    .join("");

  tbody.querySelectorAll("[data-unblock]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await fetchJson(`/api/blocklist/${encodeURIComponent(btn.dataset.unblock)}`, { method: "DELETE" });
      toast(`Removed ${btn.dataset.unblock} from blocklist`, "info");
      await loadAll();
    });
  });
}

async function openTriageDrawer(alertId) {
  const alert = await fetchJson(`/api/alerts/${alertId}`);
  state.activeAlert = alert;

  document.getElementById("triage-title").textContent = alert.title || `Alert #${alert.alert_id}`;
  document.getElementById("triage-sub").textContent = `${alert.source_ip} · ${formatTime(alert.timestamp)} UTC`;
  document.getElementById("triage-status").value = alert.status || "open";
  document.getElementById("triage-assigned").value = alert.assigned_to || "unassigned";
  document.getElementById("triage-verdict").value = alert.analyst_verdict || "";
  document.getElementById("triage-notes").value = alert.notes || "";
  document.getElementById("btn-triage-report").href = `/reports.html?id=${alert.event_id}`;

  const blockBtn = document.getElementById("btn-triage-block");
  blockBtn.textContent = alert.is_blocked ? "Unblock IP" : "Block IP";
  blockBtn.className = alert.is_blocked ? "btn btn-sm" : "btn btn-danger btn-sm";

  document.getElementById("triage-summary-box").innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
      <span class="badge badge-${esc(alert.severity)}">${esc(alert.severity)} (${alert.risk_score}/100)</span>
      <span class="badge badge-neutral">${esc((alert.protocol || "").toUpperCase())}</span>
      <span class="badge badge-neutral">${esc(alert.mitre_technique || "")}</span>
    </div>
    <p style="color:var(--text-secondary);font-size:13px;">${esc(alert.summary)}</p>
    ${alert.shell_command ? `<div class="code-block" style="margin-top:8px;">${esc(alert.shell_command)}</div>` : ""}
  `;

  document.getElementById("triage-drawer-backdrop").classList.add("open");
}

async function loadAll() {
  try {
    const [alerts, blocklist] = await Promise.all([
      fetchJson(`/api/alerts?${buildFilterQuery()}`),
      fetchJson("/api/blocklist"),
    ]);
    state.alerts = alerts;
    renderAlerts();
    renderBlocklist(blocklist);
  } catch (err) {
    toast(`Failed to load alerts: ${err.message}`, "error");
  }
}

function connectWebSocket() {
  const pill = document.getElementById("ws-status");
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/api/ws/events`);
  ws.onopen = () => {
    pill.classList.add("online");
    pill.querySelector("span:last-child").textContent = "Receiving live";
  };
  ws.onmessage = async (msg) => {
    try {
      const p = JSON.parse(msg.data);
      if (p.type === "new_event") {
        await loadAll();
      }
    } catch (_) {}
  };
  ws.onclose = () => {
    pill.classList.remove("online");
    pill.querySelector("span:last-child").textContent = "Reconnecting";
    setTimeout(connectWebSocket, 3000);
  };
}

function setup() {
  ["filter-search", "filter-severity", "filter-status", "filter-attack", "filter-protocol"].forEach((id) => {
    document.getElementById(id).addEventListener("input", loadAll);
    document.getElementById(id).addEventListener("change", loadAll);
  });

  document.getElementById("btn-refresh-alerts").addEventListener("click", loadAll);
  document.getElementById("select-all-alerts").addEventListener("change", (e) => {
    if (e.target.checked) state.alerts.forEach((a) => state.selectedIds.add(a.alert_id));
    else state.selectedIds.clear();
    renderAlerts();
  });

  async function bulkSetStatus(status) {
    if (!state.selectedIds.size) {
      toast("Select at least one alert first.", "error");
      return;
    }
    const res = await fetchJson("/api/alerts/bulk-update", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ alert_ids: [...state.selectedIds], status }),
    });
    state.selectedIds.clear();
    toast(`Updated ${res.updated} alert(s) to ${status}`, "success");
    await loadAll();
  }

  document.getElementById("btn-bulk-investigate").addEventListener("click", () => bulkSetStatus("investigating"));
  document.getElementById("btn-bulk-resolve").addEventListener("click", () => bulkSetStatus("resolved"));

  document.getElementById("btn-close-triage").addEventListener("click", () => {
    document.getElementById("triage-drawer-backdrop").classList.remove("open");
  });

  document.getElementById("triage-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeAlert) return;
    await fetchJson(`/api/alerts/${state.activeAlert.alert_id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        status: document.getElementById("triage-status").value,
        assigned_to: document.getElementById("triage-assigned").value,
        analyst_verdict: document.getElementById("triage-verdict").value,
        notes: document.getElementById("triage-notes").value,
      }),
    });
    toast("Alert triage updated", "success");
    document.getElementById("triage-drawer-backdrop").classList.remove("open");
    await loadAll();
  });

  document.getElementById("btn-triage-block").addEventListener("click", async () => {
    if (!state.activeAlert) return;
    const a = state.activeAlert;
    if (a.is_blocked) {
      await fetchJson(`/api/blocklist/${encodeURIComponent(a.source_ip)}`, { method: "DELETE" });
      toast(`Unblocked ${a.source_ip}`, "info");
    } else {
      await fetchJson("/api/blocklist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: a.source_ip, reason: a.title, risk_score: a.risk_score }),
      });
      toast(`Blocked ${a.source_ip}`, "success");
    }
    await openTriageDrawer(a.alert_id);
    await loadAll();
  });

  document.getElementById("btn-open-block-modal").addEventListener("click", () => {
    document.getElementById("block-modal-backdrop").classList.add("open");
  });
  ["btn-close-block-modal", "btn-cancel-block-modal"].forEach((id) => {
    document.getElementById(id).addEventListener("click", () => {
      document.getElementById("block-modal-backdrop").classList.remove("open");
    });
  });

  document.getElementById("block-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await fetchJson("/api/blocklist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ip: fd.get("ip"),
        risk_score: Number(fd.get("risk_score") || 85),
        reason: fd.get("reason"),
      }),
    });
    document.getElementById("block-modal-backdrop").classList.remove("open");
    e.target.reset();
    toast("IP block enforced", "success");
    await loadAll();
  });
}

setup();
loadAll();
connectWebSocket();
