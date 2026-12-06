const state = {
  reports: [],
  activeId: null,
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

function renderReportList() {
  const container = document.getElementById("reports-list");
  const q = document.getElementById("report-search").value.trim().toLowerCase();
  const filtered = state.reports.filter((r) => {
    if (!q) return true;
    return `${r.id} ${r.source_ip} ${r.attack_type} ${r.mitre_technique} ${r.summary}`.toLowerCase().includes(q);
  });

  document.getElementById("reports-count").textContent = `${filtered.length} reports`;
  if (!filtered.length) {
    container.innerHTML = `<div class="empty-state">No matching reports.</div>`;
    return;
  }

  container.innerHTML = filtered
    .map(
      (r) => `
      <div class="report-list-item ${r.id === state.activeId ? "active" : ""}" data-report-id="${r.id}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <span class="mono" style="font-weight:600;">#${r.id} · ${esc(r.source_ip)}</span>
          <span class="badge badge-${esc(r.severity)}">${esc(r.severity)} (${r.risk_score})</span>
        </div>
        <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">
          ${esc((r.attack_type || "").replace(/_/g, " "))} · ${esc((r.protocol || "").toUpperCase())} · ${esc(r.mitre_technique)}
        </div>
        <div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:3px;">${esc(formatTime(r.timestamp))} UTC</div>
      </div>
    `
    )
    .join("");

  container.querySelectorAll("[data-report-id]").forEach((item) => {
    item.addEventListener("click", () => selectReport(Number(item.dataset.reportId)));
  });
}

function renderReportDetail(r) {
  const card = document.getElementById("report-detail-card");
  const mitre = r.mitre || {};
  const iocs = r.iocs || {};
  const ml = r.ml_breakdown?.ml || {};
  const risk = r.ml_breakdown?.risk || {};

  document.getElementById("btn-reanalyze").disabled = false;
  document.getElementById("btn-export-md").href = `/api/reports/${r.id}/export?format=markdown`;
  document.getElementById("btn-export-json").href = `/api/reports/${r.id}/export?format=json`;

  const iocEntries = [
    ["Source IP", iocs.source_ip ? [iocs.source_ip] : []],
    ["Referenced IPs", iocs.ips || []],
    ["Payload URLs", iocs.urls || []],
    ["Domains", iocs.domains || []],
    ["File Hashes", iocs.hashes || []],
    ["CVEs", iocs.cves || []],
    ["Malware Signatures", iocs.malware_families || []],
  ].filter(([, arr]) => arr.length > 0);

  card.innerHTML = `
    <div class="card-header">
      <div>
        <div class="card-title">${esc(r.title || `Incident Report #${r.id}`)}</div>
        <div class="mono" style="font-size:11px;color:var(--text-muted);">
          Event #${r.id} · ${esc(formatTime(r.timestamp))} UTC · Engine: ${esc(r.llm_provider || "deterministic-soc-engine")}
        </div>
      </div>
      <span class="badge badge-${esc(r.severity)}">${esc(r.severity)} · Risk ${r.risk_score}/100</span>
    </div>
    <div class="card-body" style="display:flex;flex-direction:column;gap:18px;">
      <div class="kpi-grid" style="margin-bottom:0;">
        <div class="kpi-card">
          <div class="kpi-label">Source Host</div>
          <div class="kpi-value" style="font-size:18px;">${esc(r.source_ip)}</div>
          <div class="kpi-sub">${esc((r.protocol || "").toUpperCase())} :${r.destination_port || 0}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">ML Classification</div>
          <div class="kpi-value" style="font-size:18px;">${esc((r.attack_type || "").replace(/_/g, " "))}</div>
          <div class="kpi-sub">${(Number(r.confidence || 0) * 100).toFixed(1)}% confidence</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">MITRE ATT&amp;CK</div>
          <div class="kpi-value" style="font-size:18px;">${esc(mitre.technique_id || r.mitre_technique)}</div>
          <div class="kpi-sub">${esc(mitre.tactic || r.tactic)} — ${esc(mitre.technique_name || "")}</div>
        </div>
      </div>

      <div>
        <div class="kpi-label" style="margin-bottom:6px;">Executive Summary</div>
        <p>${esc(r.executive_summary || r.summary)}</p>
      </div>

      <div>
        <div class="kpi-label" style="margin-bottom:6px;">Attack Narrative &amp; IoT Impact</div>
        <p style="color:var(--text-secondary);">${esc(r.attack_narrative || r.summary)}</p>
        ${r.iot_impact ? `<p style="color:#fcd34d;margin-top:8px;font-size:13px;"><strong>IoT Impact:</strong> ${esc(r.iot_impact)}</p>` : ""}
      </div>

      ${r.shell_command || r.payload_url ? `
      <div>
        <div class="kpi-label" style="margin-bottom:6px;">Captured Payload &amp; Shell Telemetry</div>
        <div class="code-block">${esc(JSON.stringify({
          username: r.username || "",
          failed_logins: r.failed_logins,
          unique_ports: r.unique_ports,
          shell_command: r.shell_command,
          payload_url: r.payload_url,
          sensor_name: r.sensor_name || "",
        }, null, 2))}</div>
      </div>` : ""}

      <div>
        <div class="kpi-label" style="margin-bottom:8px;">Indicators of Compromise (IOCs)</div>
        ${iocEntries.map(([label, vals]) => `
          <div style="margin-bottom:8px;">
            <span style="font-size:12px;color:var(--text-secondary);display:inline-block;min-width:140px;">${esc(label)}:</span>
            <span class="ioc-chips" style="display:inline-flex;">
              ${vals.map((v) => `<span class="ioc-chip">${esc(v)}</span>`).join("")}
            </span>
          </div>
        `).join("")}
      </div>

      <div>
        <div class="kpi-label" style="margin-bottom:6px;">Recommended Containment Playbook</div>
        <ol style="padding-left:20px;color:var(--text-secondary);display:flex;flex-direction:column;gap:4px;">
          ${(r.recommended_actions || []).map((a) => `<li>${esc(a)}</li>`).join("")}
        </ol>
      </div>

      <div>
        <div class="kpi-label" style="margin-bottom:6px;">ML Feature Vector &amp; Risk Score Factors</div>
        <div class="code-block">${esc(JSON.stringify({ features: ml.features || {}, class_probabilities: ml.probabilities || {}, risk_factors: risk }, null, 2))}</div>
      </div>
    </div>
  `;
}

async function selectReport(eventId) {
  state.activeId = eventId;
  renderReportList();
  try {
    const report = await fetchJson(`/api/reports/${eventId}`);
    renderReportDetail(report);
  } catch (err) {
    toast(`Failed to load report #${eventId}: ${err.message}`, "error");
  }
}

async function loadReports() {
  try {
    state.reports = await fetchJson("/api/reports?limit=150");
    const params = new URLSearchParams(location.search);
    const requested = Number(params.get("id"));
    const initialId = requested || state.activeId || state.reports[0]?.id;
    renderReportList();
    if (initialId) {
      await selectReport(initialId);
    }
  } catch (err) {
    toast(`Failed to load reports: ${err.message}`, "error");
  }
}

async function openMlDiagnostics() {
  document.getElementById("ml-modal-backdrop").classList.add("open");
  const body = document.getElementById("ml-modal-body");
  body.innerHTML = `<div class="empty-state">Loading ML diagnostics...</div>`;
  const info = await fetchJson("/api/ml/info");
  body.innerHTML = `
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-neutral">${esc(info.model_type)}</span>
      <span class="badge badge-resolved">${(info.classes || []).length} Attack Classes</span>
    </div>
    <div style="font-size:12px;color:var(--text-secondary);">Model artifact: <span class="mono">${esc(info.model_path)}</span></div>
    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Feature Columns (${(info.feature_columns || []).length})</div>
      <div class="ioc-chips">${(info.feature_columns || []).map((c) => `<span class="ioc-chip">${esc(c)}</span>`).join("")}</div>
    </div>
    <div>
      <div class="kpi-label" style="margin-bottom:6px;">Normalized Class Centroids</div>
      <div class="code-block">${esc(JSON.stringify(info.centroids, null, 2))}</div>
    </div>
  `;
}

function setup() {
  document.getElementById("report-search").addEventListener("input", renderReportList);
  document.getElementById("btn-reanalyze").addEventListener("click", async () => {
    if (!state.activeId) return;
    const updated = await fetchJson(`/api/reports/${state.activeId}/analyze`, { method: "POST" });
    renderReportDetail(updated);
    toast(`Re-analyzed Incident #${state.activeId}`, "success");
  });

  document.getElementById("btn-ml-modal").addEventListener("click", openMlDiagnostics);
  ["btn-close-ml", "btn-done-ml"].forEach((id) => {
    document.getElementById(id).addEventListener("click", () => {
      document.getElementById("ml-modal-backdrop").classList.remove("open");
    });
  });

  document.getElementById("btn-retrain-ml").addEventListener("click", async () => {
    await fetchJson("/api/ml/retrain", { method: "POST" });
    toast("ML attack classifier retrained and reloaded", "success");
    await openMlDiagnostics();
  });
}

setup();
loadReports();
