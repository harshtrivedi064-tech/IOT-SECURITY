const KILL_CHAIN = ["Reconnaissance", "Initial Access", "Execution", "Installation / C2"];

function esc(value) {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function toast(message, type = "info") {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  document.getElementById("toast-stack").appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
  return res.json();
}

const demoParam = () => `include_demo=${document.getElementById("include-demo").checked}`;
const fmtTime = (iso) => (iso ? iso.replace("T", " ").slice(0, 19) : "—");

function renderKpis(summary, creds) {
  document.getElementById("k-attackers").textContent = summary.attackers;
  document.getElementById("k-critical").textContent = summary.critical_attackers;
  document.getElementById("k-campaigns").textContent = summary.campaigns;
  document.getElementById("k-hosts").textContent = summary.unique_payload_hosts;
  document.getElementById("k-blocked").textContent = summary.blocked_attackers;
  document.getElementById("k-default").textContent = `${Math.round(creds.default_credential_ratio * 100)}%`;
  document.getElementById("k-attempts").textContent = creds.attempts;

  const reached = KILL_CHAIN.map((s) => summary.kill_chain[s] || 0);
  const furthest = reached.map((n, i) => (n > 0 ? i : -1)).reduce((a, b) => Math.max(a, b), -1);
  document.getElementById("kill-chain").innerHTML = KILL_CHAIN.map((stage, i) => `
    <div class="kc-step ${i === furthest ? "active" : ""}">
      <div class="kc-count">${reached[i]}</div><div class="kc-label">${esc(stage)}</div>
    </div>`).join("");
}

function renderCampaigns(list) {
  document.getElementById("camp-count").textContent = `${list.length} campaign(s)`;
  const box = document.getElementById("campaigns");
  if (!list.length) {
    box.innerHTML = `<div class="empty-state" style="grid-column:1/-1;">No campaigns yet. Run an attack simulation from the Live Overview.</div>`;
    return;
  }
  box.innerHTML = list.map((c) => `
    <div class="camp-card">
      <h4>${esc(c.name)}</h4>
      <div class="camp-meta">
        <span><b>${c.attacker_count}</b> attacker IP(s)</span><span><b>${c.events}</b> events</span>
        <span>risk <b>${c.max_risk}</b></span><span>basis: ${esc(c.cluster_basis)}</span>
      </div>
      <div class="ioc-chips">
        ${c.malware_families.map((f) => `<span class="ioc-chip">${esc(f)}</span>`).join("")}
        ${c.techniques.map((t) => `<span class="ioc-chip">${esc(t)}</span>`).join("")}
        ${c.protocols.map((p) => `<span class="ioc-chip">${esc(p)}</span>`).join("")}
      </div>
      ${c.sample_command ? `<div class="camp-cmd">${esc(c.sample_command)}</div>` : ""}
      <div class="camp-meta mono">${esc(c.attacker_ips.slice(0, 4).join(", "))}${c.attacker_ips.length > 4 ? " …" : ""}</div>
    </div>`).join("");
}

function renderBars(id, rows) {
  const el = document.getElementById(id);
  if (!rows.length) { el.innerHTML = `<div class="empty-state">No credentials captured yet.</div>`; return; }
  const max = Math.max(...rows.map((r) => r.count));
  el.innerHTML = rows.map((r) => `
    <div class="bar-row"><div class="bar-label" title="${esc(r.value)}">${esc(r.value || "(empty)")}</div>
    <div class="bar-track"><div class="bar-fill" style="width:${(r.count / max) * 100}%"></div></div>
    <div class="bar-num">${r.count}</div></div>`).join("");
}

function renderMitre(matrix) {
  const el = document.getElementById("mitre");
  if (!matrix.tactics.length) { el.innerHTML = `<div class="empty-state">No techniques observed yet.</div>`; return; }
  el.innerHTML = matrix.tactics.map((t) => `
    <div class="mitre-col"><h5>${esc(t.tactic)}</h5>
      ${t.techniques.map((x) => {
        const a = 0.10 + 0.45 * (x.count / matrix.max_count);
        return `<a class="mitre-cell" style="background:rgba(179,38,30,${a.toFixed(2)})" href="${esc(x.url)}" target="_blank" rel="noopener">
          <span>${esc(x.technique_id)}</span><span>${x.count}</span></a>`;
      }).join("")}
    </div>`).join("");
}

function renderProfiles(list) {
  document.getElementById("profile-count").textContent = `${list.length} attackers`;
  const tbody = document.getElementById("profiles-tbody");
  if (!list.length) { tbody.innerHTML = `<tr><td colspan="9" class="empty-state">No attackers observed yet.</td></tr>`; return; }
  tbody.innerHTML = list.map((p) => `
    <tr>
      <td class="mono">${esc(p.ip)} ${p.is_blocked ? '<span class="badge badge-critical">BLOCKED</span>' : ""}${p.is_demo ? ' <span class="badge badge-neutral">DEMO</span>' : ""}</td>
      <td><span class="badge badge-${esc(p.threat_level)}">${esc(p.threat_level)} · ${p.max_risk}</span></td>
      <td>${esc(p.kill_chain_stage)}</td>
      <td class="mono">${p.events}</td>
      <td>${p.protocols.map((x) => `<span class="badge badge-neutral">${esc(x.toUpperCase())}</span>`).join(" ")}</td>
      <td class="mono" style="font-size:11px;">${esc(p.techniques.join(", "))}</td>
      <td>${esc(p.malware_families.join(", ") || "—")}</td>
      <td class="mono" style="font-size:11px;">${esc(p.usernames.map((u, i) => `${u.value}/${(p.passwords[i] || {}).value || "?"}`).join(", ") || "—")}</td>
      <td class="mono" style="font-size:11px;color:var(--text-secondary);">${esc(fmtTime(p.last_seen))}</td>
    </tr>`).join("");
}

async function load() {
  const q = demoParam();
  try {
    const [summary, creds, camps, matrix, profiles, blocklist] = await Promise.all([
      fetchJson(`/api/intel/summary?${q}`), fetchJson(`/api/intel/credentials?${q}`),
      fetchJson(`/api/intel/campaigns?${q}`), fetchJson(`/api/intel/mitre?${q}`),
      fetchJson(`/api/intel/profiles?limit=100&${q}`),
      fetch(`/api/intel/feed/blocklist.txt?${q}`).then((r) => r.text()),
    ]);
    renderKpis(summary, creds);
    renderCampaigns(camps);
    renderBars("bars-pairs", creds.top_pairs);
    renderBars("bars-pass", creds.top_passwords);
    renderMitre(matrix);
    renderProfiles(profiles);
    document.getElementById("blocklist-preview").textContent = blocklist;
    for (const [id, base] of [["dl-blocklist", "blocklist.txt"], ["dl-iocs", "iocs.csv"], ["dl-stix", "stix.json"]]) {
      document.getElementById(id).href = `/api/intel/feed/${base}?${q}`;
    }
  } catch (err) {
    toast(`Failed to load intel: ${err.message}`, "error");
  }
}

let timer = null;
function connectWebSocket() {
  const pill = document.getElementById("ws-status");
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/ws/events`);
  ws.onopen = () => { pill.classList.add("online"); pill.querySelector("span:last-child").textContent = "Receiving live"; };
  ws.onmessage = () => { clearTimeout(timer); timer = setTimeout(load, 800); };
  ws.onclose = () => { pill.classList.remove("online"); pill.querySelector("span:last-child").textContent = "Reconnecting"; setTimeout(connectWebSocket, 3000); };
}

document.getElementById("btn-refresh").addEventListener("click", load);
document.getElementById("include-demo").addEventListener("change", load);
load();
connectWebSocket();
