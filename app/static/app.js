/* Sentry dashboard */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
let currentScan = null;
let pollTimer = null;
let findingFilter = { sev: "", q: "" };

const api = async (path, opts) => {
  const res = await fetch(path, opts);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || res.statusText);
  return res.json();
};
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const sevChip = (s) => `<span class="sev sev-${s}">${s}</span>`;
const fmtTime = (t) => t ? new Date(t * 1000).toLocaleString() : "—";

/* ---------------- navigation ---------------- */
$$("nav button[data-view]").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
$$(".navgroup").forEach((g) => g.addEventListener("click", () => g.classList.toggle("open")));
function show(view) {
  stopPoll();
  stopSys();
  stopLlm();
  stopAlerts();
  stopPatches();
  stopCves();
  $$("nav button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  $$(".navgroup").forEach((g) => {
    const on = (g.dataset.views || "").split(",").includes(view);
    g.classList.toggle("parent-active", on);
    if (on) g.classList.add("open");
  });
  $$(".view").forEach((v) => v.classList.add("hidden"));
  $(`#view-${view}`).classList.remove("hidden");
  if (view === "dashboard") loadDashboard();
  if (view === "scans") loadScans();
  if (view === "newscan") { loadProfiles(); loadCredPicker(); }
  if (view === "systems") loadSystems();
  if (view === "patches") loadPatches();
  if (view === "cves") loadCves();
  if (view === "users") loadUsers();
  if (view === "alerts") loadAlerts();
  if (view === "llm") loadLlm();
  if (view === "crossbench") { const f = $("#cb-frame"); if (!f.getAttribute("src")) f.setAttribute("src", "/crossbench/"); }
  if (view === "creds") loadCredView();
  if (view === "plugins") loadPlugins();
}

/* ---------------- dashboard ---------------- */
async function loadDashboard() {
  const [ov, stats] = await Promise.all([
    api("/api/overview"), api("/api/stats")]);
  const kpi = (n, label, names, cls, goto, title) => `
    <div class="card kpi${n ? " " + cls : ""}"${goto ? ` data-goto="${goto}"` : ""} title="${esc(title || "")}">
      <b>${n}</b><span>${label}</span>
      <div class="kpi-names">${names.length
        ? names.slice(0, 4).map(esc).join(", ") + (names.length > 4 ? ` +${names.length - 4}` : "")
        : "all clear"}</div>
    </div>`;
  $("#stat-cards").innerHTML =
    kpi(ov.offline.length, "systems offline",
        ov.offline.map((x) => x.name), "kpi-bad", "systems",
        "monitored systems whose SSH link is unreachable") +
    kpi(ov.needs_patch.length, "need patching",
        ov.needs_patch.map((x) => `${x.name}${x.reboot ? " ⟳" : ""}`), "kpi-warn", "patches",
        "pending OS updates or a reboot is required (⟳)") +
    kpi(ov.vuln.length, "medium/high vulns",
        ov.vuln.map((x) => `${x.name} (${x.critical + x.high + x.medium})`), "kpi-bad", "scans",
        "monitored systems with medium+ severity findings in their latest scan") +
    kpi(ov.smart_issues.length, "SMART issues",
        ov.smart_issues.map((x) => x.name), "kpi-warn", "systems",
        "disks with failing SMART health or bad sector counters") +
    kpi([...new Set((ov.infra || []).map((x) => x.system))].length,
        "infra issues",
        [...new Set((ov.infra || []).map((x) => x.system))], "kpi-warn", "",
        "sustained high temps, disk ≥80%, or CPU/RAM >80% for 2h") +
    kpi((ov.cve && ov.cve.total) || 0, "CVE hits",
        ov.cve && ov.cve.new ? [`${ov.cve.new} new`] : [], "kpi-warn", "cves",
        "known CVEs affecting installed packages on monitored systems (OSV.dev) — click for details");
  $$("#stat-cards .kpi[data-goto]").forEach((el) =>
    el.addEventListener("click", () => show(el.dataset.goto)));
  const sc = stats.severity_counts;
  const max = Math.max(1, ...SEV_ORDER.map((s) => sc[s] || 0));
  $("#sev-bars").innerHTML = SEV_ORDER.map((s) => `
    <div class="sev-bar-row">${sevChip(s)}
      <div class="bar"><i style="width:${((sc[s] || 0) / max) * 100}%; background:var(--${{critical:'crit',high:'high',medium:'med',low:'low',info:'info'}[s]})"></i></div>
      <span class="muted">${sc[s] || 0}</span></div>`).join("");
  renderDashPatch(ov);
  renderInfra(ov);
}

function renderInfra(ov) {
  const el = $("#infra-issues");
  if (!el) return;
  const note = $("#infra-note");
  if (note) note.textContent = "temps ≥85°C/1h · disk ≥80% · CPU/RAM >80% for 2h";
  const infra = ov.infra || [];
  if (!infra.length) {
    el.innerHTML = `<p class="muted" style="margin:0">All clear — no sustained high temps, full disks or high CPU/RAM load.</p>`;
    return;
  }
  el.innerHTML = `<table><tr><th></th><th>System</th><th>Issue</th></tr>` +
    infra.map((x) => `<tr><td><span class="dot ${x.severity === "high" ? "bad" : "warn"}"></span></td>` +
      `<td>${esc(x.system)}</td><td>${esc(x.detail)}</td></tr>`).join("") + `</table>`;
}

/* ---------------- CVEs (installed packages vs OSV.dev) ---------------- */
let cveTimer = null;
let cveCache = null;

function stopCves() { if (cveTimer) { clearInterval(cveTimer); cveTimer = null; } }

async function loadCves() {
  try {
    const d = await api("/api/cves");
    cveCache = d;
    renderCves(d);
    if (d.job && d.job.status === "running") {
      if (!cveTimer) cveTimer = setInterval(loadCves, 5000);
    } else {
      stopCves();
    }
  } catch (e) { console.error(e); }
}

function renderCves(d) {
  const job = d.job;
  const counts = d.counts || { total: 0, new: 0, systems: 0 };
  $("#cve-summary").textContent =
    `${counts.total} CVE findings · ${counts.new} new · ${counts.systems} systems affected` +
    (job && job.finished_at ? ` · last check ${fmtAgo(job.finished_at)}` : " · never checked");
  const jobEl = $("#cve-job");
  if (job) {
    jobEl.className = job.status === "failed" ? "err" : "muted";
    jobEl.textContent = job.status === "running" ? "⏳ check running…" :
      (job.status === "failed" ? `✗ ${job.message}` : (job.message || ""));
  } else {
    jobEl.className = "muted";
    jobEl.textContent = "No check has run yet — click “Check now”.";
  }
  renderCveTable(d.findings || [], d.cutoff);
}

function renderCveTable(findings, cutoff) {
  const el = $("#cve-table");
  const sevRank = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
  const q = ($("#cve-filter").value || "").toLowerCase();
  const sev = $("#cve-sev").value;
  let rows = findings;
  if (sev) rows = rows.filter((x) => x.severity === sev);
  if (q) rows = rows.filter((x) =>
    (x.package + " " + x.vuln_id + " " + (x.aliases || []).join(" ") + " " +
     (x.systems || []).join(" ")).toLowerCase().includes(q));
  rows = rows.slice().sort((a, b) =>
    (sevRank[a.severity] ?? 4) - (sevRank[b.severity] ?? 4) ||
    (b.first_seen || 0) - (a.first_seen || 0));
  if (!rows.length) {
    el.innerHTML = `<p class="muted" style="margin:0">No CVE findings${findings.length ? " match the filter" : " — fleet looks clean (or no check has run yet)"}.</p>`;
    return;
  }
  const MAX_ROWS = 400;
  const shown = rows.slice(0, MAX_ROWS);
  const sevHtml = (s) => s === "unknown"
    ? `<span class="sev sev-info">unknown</span>` : sevChip(s);
  el.innerHTML = (rows.length > MAX_ROWS ? `<p class="muted" style="margin:0 0 .4rem">Showing the ${MAX_ROWS} highest-severity of ${rows.length} findings — narrow the filter to see the rest.</p>` : "") +
    `<table><tr><th>Sev</th><th>CVE</th><th>Package</th><th>Fixed in</th><th>Systems</th><th>Seen</th></tr>` +
    shown.map((x, i) => {
      const isNew = cutoff && x.first_seen >= cutoff;
      const isUpd = cutoff && x.updated_at && x.updated_at >= cutoff;
      const badges = (isNew ? '<span class="badge error">NEW</span> ' : "") +
        (isUpd ? '<span class="badge running">UPDATED</span> ' : "");
      const aliasList = (x.aliases || []).filter((a) => a !== x.vuln_id);
      return `<tr class="cve-row" data-i="${i}" style="cursor:pointer">
        <td>${sevHtml(x.severity)}</td>
        <td><b>${esc(x.vuln_id)}</b> ${badges}${aliasList.length ? `<br><span class="muted" style="font-size:.72rem">${esc(aliasList.join(", "))}</span>` : ""}</td>
        <td>${esc(x.package)} <span class="muted">${esc(x.version)}</span></td>
        <td>${x.fixed_in ? `<code style="font-size:.75rem">${esc(x.fixed_in)}</code>` : "—"}</td>
        <td>${esc((x.systems || []).join(", "))}</td>
        <td class="muted" style="font-size:.75rem">${fmtAgo(x.first_seen)}</td></tr>
        <tr class="cve-details hidden" data-d="${i}"><td colspan="6">
          <p style="margin:0">${esc(x.details || "No description available.")}</p>
          <p class="muted" style="font-size:.75rem;margin:.3rem 0 0">ecosystem ${esc(x.ecosystem)} · published ${esc(x.published || "?")} · first seen ${fmtAgo(x.first_seen)} · last seen ${fmtAgo(x.last_seen)}${x.updated_at ? ` · updated ${fmtAgo(x.updated_at)}` : ""}</p>
        </td></tr>`;
    }).join("") + `</table>`;
  $$("#cve-table tr.cve-row").forEach((tr) => tr.addEventListener("click", () => {
    const det = $(`#cve-table tr.cve-details[data-d="${tr.dataset.i}"]`);
    if (det) det.classList.toggle("hidden");
  }));
}

$("#cve-check-now").addEventListener("click", async () => {
  const btn = $("#cve-check-now");
  btn.disabled = true;
  try {
    await api("/api/cves/check", { method: "POST" });
    const jobEl = $("#cve-job");
    jobEl.className = "muted";
    jobEl.textContent = "⏳ check started — queries every installed package against OSV.dev; can take a few minutes.";
    loadCves();
  } catch (e) {
    const jobEl = $("#cve-job");
    jobEl.className = "err";
    jobEl.textContent = "✗ " + (e.message || e);
  } finally { btn.disabled = false; }
});
$("#cve-filter").addEventListener("input", () => { if (cveCache) renderCveTable(cveCache.findings || [], cveCache.cutoff); });
$("#cve-sev").addEventListener("change", () => { if (cveCache) renderCveTable(cveCache.findings || [], cveCache.cutoff); });

function renderDashPatch(ov) {
  const el = $("#dash-patch");
  if (!el) return;
  if (!ov.needs_patch.length) {
    el.innerHTML = `<p class="muted" style="margin:0">All monitored systems are up to date — no pending OS updates or reboots.</p>`;
    return;
  }
  el.innerHTML = `
    <table><tr><th>System</th><th>Pending</th><th>Security</th><th>Reboot</th></tr>
    ${ov.needs_patch.map((x) => `<tr>
      <td>${esc(x.name)}</td><td><b>${x.pending}</b></td>
      <td>${x.security ? `<b class="err">${x.security}</b>` : "0"}</td>
      <td>${x.reboot ? '<span class="badge error">required</span>' : "—"}</td>
    </tr>`).join("")}</table>
    <p style="margin:.5rem 0 0"><a href="#" id="dash-patches-link">Open Patches →</a></p>`;
  const link = $("#dash-patches-link");
  if (link) link.addEventListener("click", (e) => { e.preventDefault(); show("patches"); });
}

function scansTable(scans) {
  if (!scans.length) return `<p class="muted">No scans yet — start one from “New Scan”.</p>`;
  return `<table><tr><th>Name</th><th>Targets</th><th>Ports</th><th>Status</th><th>Progress</th><th>Findings</th><th>Risk</th><th>Started</th><th></th></tr>` +
    scans.map((s) => `<tr class="clickable" data-scan="${s.id}">
      <td>${esc(s.name)}<br><span class="muted" style="font-size:.72rem">${s.id}</span></td>
      <td>${esc(s.targets.slice(0, 3).join(", "))}${s.targets.length > 3 ? ` +${s.targets.length - 3}` : ""}</td>
      <td>${s.ports_count}</td>
      <td><span class="badge ${s.status}">${s.status}</span></td>
      <td><div class="bar" style="width:90px"><i style="width:${Math.round((s.progress || 0) * 100)}%"></i></div></td>
      <td>${s.findings_count ?? ""}</td><td>${s.risk_score || ""}</td>
      <td>${fmtTime(s.started_at)}</td>
      <td><button class="btn small danger" data-del="${s.id}">✕</button></td></tr>`).join("") + "</table>";
}

function bindScanRows() {
  $$("tr[data-scan]").forEach((tr) => tr.addEventListener("click", (e) => {
    if (e.target.dataset.del) return;
    openScan(tr.dataset.scan);
  }));
  $$("button[data-del]").forEach((b) => b.addEventListener("click", async (e) => {
    e.stopPropagation();
    if (!confirm("Delete this scan?")) return;
    await api(`/api/scans/${b.dataset.del}`, { method: "DELETE" });
    loadScans();
  }));
}

/* ---------------- scans list ---------------- */
async function loadScans() {
  $("#scans-list").innerHTML = scansTable(await api("/api/scans"));
  bindScanRows();
}

/* ---------------- new scan ---------------- */
let profilesLoaded = false;
async function loadProfiles() {
  if (profilesLoaded) return;
  const profiles = await api("/api/profiles");
  $("#f-profile").innerHTML = Object.entries(profiles).map(([k, v]) =>
    `<option value="${k}">${esc(v.label)} (${v.count} ports)</option>`).join("") +
    `<option value="custom">Custom list…</option>`;
  profilesLoaded = true;
}
$("#f-profile").addEventListener("change", (e) => {
  $("#f-custom").disabled = e.target.value !== "custom";
});
$("#scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#scan-error").textContent = "";
  const body = {
    name: $("#f-name").value, targets: $("#f-targets").value,
    port_profile: $("#f-profile").value, custom_ports: $("#f-custom").value,
    timeout: parseFloat($("#f-timeout").value), concurrency: parseInt($("#f-conc").value),
    active_probes: $("#f-probes").checked, max_hosts: parseInt($("#f-maxhosts").value),
    credential_ids: [...$$("#f-creds input:checked")].map((i) => i.value),
  };
  try {
    const r = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    openScan(r.id);
  } catch (err) {
    $("#scan-error").textContent = err.message;
  }
});

/* ---------------- scan detail ---------------- */
async function openScan(id) {
  currentScan = id;
  showNoNav("scan");
  await renderScan();
  startPoll();
}
function showNoNav(view) {
  $$(".view").forEach((v) => v.classList.add("hidden"));
  $$(".sidebar nav button").forEach((b) => b.classList.remove("active"));
  $(`#view-${view}`).classList.remove("hidden");
}
$("#back-scans").addEventListener("click", () => show("scans"));
$("#cancel-scan").addEventListener("click", async () => {
  if (!currentScan) return;
  try { await api(`/api/scans/${currentScan}/cancel`, { method: "POST" }); } catch (e) { /* already done */ }
});

async function renderScan() {
  const data = await api(`/api/scans/${currentScan}`);
  const s = data.scan;
  $("#scan-title").innerHTML = `${esc(s.name)} <span class="badge ${s.status}">${s.status}</span>`;
  $("#cancel-scan").style.display = ["running", "queued", "cancelling"].includes(s.status) ? "" : "none";
  $("#scan-progress").innerHTML = `
    <div>${esc(s.targets.join(", "))} · profile <b>${esc(s.port_profile)}</b> · ${s.ports_count} ports
      ${s.opts && s.opts.active_probes ? " · active probes on" : " · passive only"}
      ${(s.credential_ids || []).length ? ` · ${s.credential_ids.length} credential(s)` : ""}</div>
    <div class="progress-line"><div class="bar"><i style="width:${Math.round((s.progress || 0) * 100)}%"></i></div>
      <span class="muted">${esc(s.phase || "")}</span></div>
    ${s.finished_at ? `<span class="muted">finished ${fmtTime(s.finished_at)} · risk score ${s.risk_score}</span>` : ""}`;
  $("#scan-hosts").innerHTML = data.hosts.map((h) => `
    <div class="hostcard"><h3>${esc(h.address)} ${h.status === "down" ? '<span class="muted">(down)</span>' : ""}</h3>
      <span class="pill muted">${h.open_ports} ports open · risk ${h.risk_score}</span>
      ${h.os ? `<span class="pill" title="detected via credentialed audit">${esc(h.os)}</span>` : ""}<br>
      ${SEV_ORDER.filter((sv) => h[sv]).map((sv) => `<span class="pill">${sevChip(sv)} <b>${h[sv]}</b></span>`).join("")}
    </div>`).join("");
  renderFindings(data.findings);
  loadInventory(currentScan);
  if (["completed", "cancelled", "error"].includes(s.status)) stopPoll();
}
window._allFindings = [];
function renderFindings(findings) {
  window._allFindings = findings;
  let rows = findings;
  if (findingFilter.sev) rows = rows.filter((f) => f.severity === findingFilter.sev);
  if (findingFilter.q) {
    const q = findingFilter.q.toLowerCase();
    rows = rows.filter((f) => (f.name + f.host + f.evidence + f.plugin_id).toLowerCase().includes(q));
  }
  $("#findings-table").innerHTML =
    `<tr><th>Sev</th><th>Host</th><th>Port</th><th>Plugin</th><th>Finding</th><th>Evidence</th></tr>` +
    rows.map((f, i) => `<tr class="clickable" data-f="${findings.indexOf(f)}">
      <td>${sevChip(f.severity)}</td><td>${esc(f.host)}</td><td>${f.port ?? ""}</td>
      <td class=muted>${esc(f.plugin_id)}</td><td>${esc(f.name)}</td>
      <td class="evi">${esc(f.evidence)}</td></tr>`).join("") ||
    `<tr><td colspan=6 class=muted>no findings${rows.length ? "" : " match"}</td></tr>`;
  $$("#findings-table tr[data-f]").forEach((tr) =>
    tr.addEventListener("click", () => showFinding(window._allFindings[tr.dataset.f])));
}
$$(".filter").forEach((el) => el.addEventListener("click", () => {
  $$(".filter").forEach((x) => x.classList.remove("active"));
  el.classList.add("active");
  findingFilter.sev = el.dataset.sev;
  renderFindings(window._allFindings);
}));
$("#f-search").addEventListener("input", (e) => {
  findingFilter.q = e.target.value;
  renderFindings(window._allFindings);
});

function showFinding(f) {
  const cveLinks = f.references.map((r) =>
    r.startsWith("CVE-") ? `<a target="_blank" href="https://nvd.nist.gov/vuln/detail/${r}">${r}</a>` : esc(r));
  $("#modal-body").innerHTML = `
    <h2>${esc(f.name)}</h2>
    <p>${sevChip(f.severity)} <span class="muted">CVSS ${f.cvss} · ${esc(f.plugin_id)} · ${esc(f.family)} · ${esc(f.host)}${f.port ? ":" + f.port : ""}</span></p>
    <div class="section"><h4>Description</h4><pre>${esc(f.description)}</pre></div>
    <div class="section"><h4>Evidence</h4><pre>${esc(f.evidence)}</pre></div>
    <div class="section"><h4>Solution</h4><pre>${esc(f.solution)}</pre></div>
    <div class="section"><h4>References</h4><pre>${cveLinks.join(", ") || "—"}</pre></div>`;
  $("#modal").classList.remove("hidden");
}
function closeModal() { $("#modal").classList.add("hidden"); }
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });

function exportScan(fmt) {
  window.open(`/api/scans/${currentScan}/export?format=${fmt}`, "_blank");
}

function startPoll() { stopPoll(); pollTimer = setInterval(renderScan, 2000); }
function stopPoll() { if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } }

/* ---------------- credentials ---------------- */
let credList = [];
let credViewBound = false;

async function loadCredPicker() {
  credList = await api("/api/credentials");
  const box = $("#f-creds");
  if (!credList.length) {
    box.innerHTML = `<div class="cred-check"><input type="checkbox" disabled>
      No credentials configured — add them under “Credentials” to audit patches, config, users and software.</div>`;
    return;
  }
  box.innerHTML = credList.map((c) => `
    <label class="cred-check"><input type="checkbox" value="${esc(c.id)}">
      <b>${esc(c.name)}</b> <span class="muted">(${c.type} · ${esc(c.username)}${c.host_pattern ? " · " + esc(c.host_pattern) : " · all hosts"})</span></label>`).join("") +
    `<div class="muted" style="font-size:.75rem;margin-top:.35rem">Selected credentials log in to matching hosts after the port scan and pull OS, patches, packages, users, software and config data.</div>`;
}

async function loadCredView() {
  credList = await api("/api/credentials");
  $("#creds-list").innerHTML = credTable(credList);
  bindCredRows();
  if (!credViewBound) {
    credViewBound = true;
    $("#c-type").addEventListener("change", () => {
      const winrm = $("#c-type").value === "winrm";
      $("#c-transport-wrap").classList.toggle("hidden", !winrm);
      $("#c-key-wrap").classList.toggle("hidden", winrm);
      $("#c-port").placeholder = winrm ? "5985" : "22";
    });
    $("#c-save").addEventListener("click", async () => {
      $("#cred-msg").className = "err"; $("#cred-msg").textContent = "";
      try {
        const r = await api("/api/credentials", { method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: $("#c-name").value, type: $("#c-type").value,
            host_pattern: $("#c-pattern").value,
            port: $("#c-port").value ? parseInt($("#c-port").value) : null,
            username: $("#c-user").value, password: $("#c-pass").value,
            private_key: $("#c-key").value, transport: $("#c-transport").value,
          }) });
        $("#cred-msg").className = "ok";
        $("#cred-msg").textContent = `Saved (id ${r.id}). Enter a host on the right and press “Test connection”.`;
        $("#c-pass").value = ""; $("#c-key").value = "";
        loadCredView();
      } catch (err) { $("#cred-msg").textContent = err.message; }
    });
    $("#c-test").addEventListener("click", () => {
      if (!credList.length) { $("#cred-msg").className = "err"; $("#cred-msg").textContent = "save a credential first"; return; }
      testCred(credList[0].id);   // newest
    });
  }
}

async function testCred(id) {
  if (!(me && me.role === "admin")) {
    $("#cred-msg").className = "err";
    $("#cred-msg").textContent = "only admins can test stored credentials";
    return;
  }
  const host = $("#c-testhost").value.trim();
  $("#cred-msg").className = "err";
  if (!host) { $("#cred-msg").textContent = "enter a target host next to the Test button first"; return; }
  $("#cred-msg").textContent = "testing…";
  try {
    const r = await api(`/api/credentials/${id}/test?host=${encodeURIComponent(host)}`, { method: "POST" });
    $("#cred-msg").className = r.ok ? "ok" : "err";
    $("#cred-msg").textContent = r.ok ? `OK — ${r.uname || r.output}` : (r.error || "failed");
  } catch (err) { $("#cred-msg").textContent = err.message; }
}

function credTable(creds) {
  if (!creds.length) return `<p class="muted">No credentials yet.</p>`;
  const canTest = !!(me && me.role === "admin");
  return `<table><tr><th>Name</th><th>Type</th><th>User</th><th>Port</th><th>Host pattern</th><th>Created</th><th></th></tr>` +
    creds.map((c) => `<tr>
      <td>${esc(c.name)}</td>
      <td><span class="pill">${c.type}</span></td>
      <td>${esc(c.username)}</td><td>${c.port}</td>
      <td class="muted">${esc(c.host_pattern || "all hosts")}</td>
      <td class="muted">${fmtTime(c.created_at)}</td>
      <td>${canTest ? `<button class="btn small" data-ctest="${esc(c.id)}">Test</button>` : ""}
          <button class="btn small danger" data-cdel="${esc(c.id)}">✕</button></td></tr>`).join("") + "</table>";
}

function bindCredRows() {
  $$("button[data-cdel]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm("Delete this credential?")) return;
    await api(`/api/credentials/${b.dataset.cdel}`, { method: "DELETE" });
    loadCredView();
  }));
  $$("button[data-ctest]").forEach((b) => b.addEventListener("click", () => testCred(b.dataset.ctest)));
}

/* ---------------- inventory ---------------- */
async function loadInventory(scanId) {
  let inv;
  try { inv = await api(`/api/scans/${scanId}/inventory`); } catch { return; }
  const hosts = Object.keys(inv);
  if (!hosts.length) { $("#scan-inventory").classList.add("hidden"); return; }
  $("#scan-inventory").classList.remove("hidden");
  $("#inv-body").innerHTML = hosts.map((host) => {
    const fams = inv[host];
    return Object.entries(fams).map(([family, d]) => `
      <div class="inv-host">
        <h3>${esc(host)} <span class="pill">${esc(family)}</span>
          <span class="muted" style="font-weight:400">${esc(d.os_name || d.caption || "")}</span>
          ${d.kernel ? `<span class="muted" style="font-weight:400">kernel ${esc(d.kernel)}</span>` : ""}</h3>
        <div class="inv-counts">
          ${(d.users || []).length ? `<span class="pill"><b>${d.users.length}</b> users</span>` : ""}
          ${(d.packages || []).length ? `<span class="pill"><b>${d.packages.length}</b> packages</span>` : ""}
          ${(d.software || []).length ? `<span class="pill"><b>${d.software.length}</b> applications</span>` : ""}
          ${(d.hotfixes || []).length ? `<span class="pill"><b>${d.hotfixes.length}</b> updates</span>` : ""}
          ${(d.services || []).length ? `<span class="pill"><b>${d.services.length}</b> services</span>` : ""}
          ${d.pending && d.pending.count ? `<span class="pill"><b>${d.pending.count}</b> updates pending${d.pending.security ? ` (${d.pending.security} security)` : ""}</span>` : ""}
          ${(d.disks || []).length ? `<span class="pill"><b>${d.disks.length}</b> disks</span>` : ""}
          ${(d.temps || []).length ? `<span class="pill"><b>${d.temps.length}</b> sensors</span>` : ""}
          ${d.hardware && d.hardware.cpu_model ? `<span class="pill">${esc(String(d.hardware.cpu_model).slice(0, 40))}${d.hardware.ram_mb ? ` · ${Math.round(d.hardware.ram_mb / 1024)} GB` : ""}</span>` : ""}
        </div>
        ${(d.users || []).length ? `<div class="inv-block"><details><summary>Users (${d.users.length})</summary>
          <table><tr><th>Name</th><th>UID / SID</th><th>Shell / status</th></tr>
          ${d.users.map((u) => `<tr><td>${esc(u.name)}</td><td>${esc(u.uid || u.sid || "")}</td>
            <td class="muted">${esc(u.shell || (u.disabled === false ? "enabled" : u.disabled === true ? "disabled" : ""))}</td></tr>`).join("")}
          </table></details></div>` : ""}
        ${(d.software || []).length ? `<div class="inv-block"><details><summary>Installed software (${d.software.length})</summary>
          <table><tr><th>Name</th><th>Version</th><th>Publisher</th></tr>
          ${d.software.map((s) => `<tr><td>${esc(s.name)}</td><td>${esc(s.version || "")}</td><td class="muted">${esc(s.publisher || "")}</td></tr>`).join("")}
          </table></details></div>` : ""}
        ${(d.packages || []).length ? `<div class="inv-block"><details><summary>Installed packages (${d.packages.length})</summary>
          <table><tr><th>Package</th><th>Version</th></tr>
          ${d.packages.map((p) => `<tr><td>${esc(p.name)}</td><td>${esc(p.version)}</td></tr>`).join("")}
          </table></details></div>` : ""}
        ${(d.hotfixes || []).length ? `<div class="inv-block"><details><summary>Windows updates (${d.hotfixes.length})</summary>
          <div>${d.hotfixes.map(esc).join(" · ")}</div></details></div>` : ""}
        ${d.pending && d.pending.count ? `<div class="inv-block"><details open><summary>Pending updates (${d.pending.count}${d.pending.security ? `, ${d.pending.security} security` : ""}) via ${esc(d.pending.pm)}</summary>
          <table><tr><th>Package</th><th>Installed</th><th>Available</th><th>Security</th></tr>
          ${(d.pending.sample || []).map((p) => `<tr><td>${esc(p.name)}</td><td class=muted>${esc(p.from || "")}</td>
            <td>${esc(p.to)}</td><td>${p.security ? '<span class="sev sev-high">sec</span>' : ""}</td></tr>`).join("")}
          ${d.pending.count > (d.pending.sample || []).length ? `<tr><td colspan=4 class=muted>… ${d.pending.count - d.pending.sample.length} more</td></tr>` : ""}
          </table></details></div>` : ""}
        ${(d.services || []).length ? `<div class="inv-block"><details><summary>Services (${d.services.length})</summary>
          <div>${d.services.map(esc).join(" · ")}</div></details></div>` : ""}
        ${(d.disks || []).length ? `<div class="inv-block"><details open><summary>Disks &amp; SMART (${d.disks.length})</summary>
          <table><tr><th>Device</th><th>Model</th><th>Serial</th><th>Size</th><th>Health</th><th>Temp</th><th>Power-on</th><th>Wear</th></tr>
          ${d.disks.map((dd) => `<tr><td>${esc(dd.name)}</td><td>${esc(dd.model || "")}</td>
            <td class="muted">${esc(dd.serial || "")}</td><td>${esc(dd.size || "")}</td>
            <td>${dd.smart ? `<span class="badge ${dd.health === "PASSED" ? "completed" : dd.health === "FAILED" ? "error" : ""}">${esc(dd.health || "?")}</span>` : '<span class="muted">no SMART</span>'}</td>
            <td>${dd.temp_c != null ? dd.temp_c + "°C" : "—"}</td>
            <td>${dd.power_on_hours != null ? dd.power_on_hours + "h" : "—"}</td>
            <td>${dd.wear_pct != null ? dd.wear_pct + "%" : "—"}</td></tr>`).join("")}
          </table></details></div>` : ""}
        ${(d.temps || []).length ? `<div class="inv-block"><summary style="display:none"></summary><div style="margin:.35rem 0">${d.temps.slice(0, 12).map((t) => `<span class="pill">${esc(t.name)} <b>${t.c}°C</b></span>`).join(" ")}</div></div>` : ""}
        ${(d.sockets || []).length ? `<div class="inv-block"><details><summary>Listening sockets (${d.sockets.length})</summary>
          <div class="muted" style="font-family:monospace;font-size:.72rem">${d.sockets.map(esc).join("<br>")}</div></details></div>` : ""}
      </div>`).join("");
  }).join("");
}

/* ---------------- plugins ---------------- */
async function loadPlugins() {
  const plugins = await api("/api/plugins");
  $("#plugins-table").innerHTML =
    `<tr><th>ID</th><th>Name</th><th>Family</th><th>Sev</th><th>CVSS</th><th>Detection</th><th>CVEs</th></tr>` +
    plugins.map((p) => `<tr class="clickable" data-p="${esc(p.id)}">
      <td>${esc(p.id)}</td><td>${esc(p.name)}</td><td class=muted>${esc(p.family)}</td>
      <td>${sevChip(p.severity)}</td><td>${p.cvss}</td>
      <td class=muted>${esc(p.detection.type)}</td>
      <td class=muted>${esc((p.cves || []).join(", "))}</td></tr>`).join("");
  $$("#plugins-table tr[data-p]").forEach((tr) => tr.addEventListener("click", () => {
    const p = plugins.find((x) => x.id === tr.dataset.p);
    $("#modal-body").innerHTML = `
      <h2>${esc(p.name)}</h2>
      <p>${sevChip(p.severity)} <span class="muted">CVSS ${p.cvss} · ${esc(p.id)} · ${esc(p.family)}</span></p>
      <div class="section"><h4>Description</h4><pre>${esc(p.description)}</pre></div>
      <div class="section"><h4>Solution</h4><pre>${esc(p.solution)}</pre></div>
      <div class="section"><h4>Detection logic</h4><pre>${esc(JSON.stringify(p.detection, null, 2))}</pre></div>
      <div class="section"><h4>References</h4><pre>${esc([...(p.cves || []), ...(p.refs || [])].join(", ")) || "—"}</pre></div>`;
    $("#modal").classList.remove("hidden");
  }));
}

/* ---------------- systems (live monitoring) ---------------- */
let sysTimer = null, sysES = null, currentSys = null, sysHours = 1, sysSince = 0, dockerTimer = null;
const sysCharts = {};
const PALETTE = ["#4f8cff", "#2ecc71", "#e67e22", "#e74c3c", "#9b59b6", "#1abc9c"];
const fmtN = (v, d = 1) => v == null ? "—" : (Math.round(v * 10 ** d) / 10 ** d);
const fmtUp = (sec) => {
  if (sec == null) return "—";
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
};

function stopSys() {
  if (sysTimer) { clearInterval(sysTimer); sysTimer = null; }
  if (dockerTimer) { clearInterval(dockerTimer); dockerTimer = null; }
  if (sysES) { sysES.close(); sysES = null; }
  for (const k of Object.keys(sysCharts)) { sysCharts[k].destroy(); delete sysCharts[k]; }
}

async function loadSystems() {
  stopSys();
  const [systems, creds] = await Promise.all([api("/api/systems"), api("/api/credentials")]);
  $("#s-cred").innerHTML = creds.filter((c) => c.type === "ssh")
    .map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.username)})</option>`).join("")
    || `<option value="">— create an SSH credential first —</option>`;
  renderSysGrid(systems);
  sysTimer = setInterval(async () => {
    if (!$("#view-systems").classList.contains("hidden"))
      renderSysGrid(await api("/api/systems"));
  }, 5000);
}

function renderSysGrid(systems) {
  $("#systems-grid").innerHTML = systems.map((s) => {
    const m = s.last_metric || {};
    const dot = s.status === "monitoring" ? "ok" : (s.status === "unreachable" || s.status === "no-credential" ? "bad" : "warn");
    return `<div class="syscard${s.enabled ? "" : " off"}" data-sys="${esc(s.id)}">
      <div class="syscard-head"><span class="dot ${dot}"></span><b>${esc(s.name)}</b>
        <span class="muted">${esc(s.host)}</span></div>
      <div class="syscard-stats">
        <span title="CPU load">CPU <b>${fmtN(m.cpu)}%</b></span>
        <span title="Memory used">RAM <b>${fmtN(m.mem_pct)}%</b></span>
        <span title="Hottest sensor">°C <b>${m.temp_max != null ? fmtN(m.temp_max) : "—"}</b></span>
        <span title="Fullest filesystem">Disk <b>${fmtN(m.disk_pct)}%</b></span>
        <span title="Network in/out">Net <b>${fmtN(m.net_rx_kbps, 0)}</b>/<b>${fmtN(m.net_tx_kbps, 0)}</b> kb/s</span>
        <span title="System uptime (since last boot)">Up <b>${fmtUp(m.uptime_sec)}</b></span>
      </div>
      <div class="muted syscard-sub">${esc(s.os_name || "")} · ${s.enabled ? s.status : "paused"}</div>
    </div>`;
  }).join("") || `<p class="muted">No monitored systems — “＋ Monitor a new system” above. A credential with SSH access is required.</p>`;
  $$(".syscard[data-sys]").forEach((c) => c.addEventListener("click", () => openSystem(c.dataset.sys)));
}

$("#s-add").addEventListener("click", async () => {
  $("#sys-msg").className = "err"; $("#sys-msg").textContent = "";
  try {
    await api("/api/systems", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: $("#s-name").value, host: $("#s-host").value,
        port: parseInt($("#s-port").value || "22"), credential_id: $("#s-cred").value }) });
    $("#s-name").value = ""; $("#s-host").value = "";
    loadSystems();
  } catch (err) { $("#sys-msg").textContent = err.message; }
});

async function openSystem(id) {
  stopSys();
  currentSys = id;
  showNoNav("sysdetail");
  const systems = await api("/api/systems");
  const sys = systems.find((s) => s.id === id);
  if (!sys) return show("systems");
  $("#sys-title").textContent = sys.name;
  $("#sys-status").className = `badge ${sys.status === "monitoring" ? "completed" : "error"}`;
  $("#sys-status").textContent = sys.status;
  $("#sys-toggle").textContent = sys.enabled ? "Pause" : "Resume";
  await renderCharts(sysHours);
  loadSysSmart(id);
  loadSysDocker(id);
  dockerTimer = setInterval(() => { if (currentSys) loadSysDocker(currentSys); }, 15000);
  if (sys.last_metric) updateTiles(sys.last_metric);
  sysES = new EventSource(`/api/systems/${id}/stream`);
  sysES.onmessage = (e) => pushLive(JSON.parse(e.data));
  $("#sys-live-note").textContent = "live · 5s samples · 24h full resolution, hourly history kept";
}

async function renderCharts(hours) {
  sysHours = hours;
  sysSince = Date.now() / 1000 - hours * 3600;
  const r = await api(`/api/systems/${currentSys}/metrics?hours=${hours}`);
  const pts = r.points;
  const tsFmt = (v) => {
    const d = new Date(v * 1000);
    return hours > 24 ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
                      : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  };
  const mk = (canvasId, series) => {
    if (sysCharts[canvasId]) sysCharts[canvasId].destroy();
    sysCharts[canvasId] = new Chart($(canvasId), {
      type: "line",
      data: { datasets: series.map((s, i) => ({
        label: s.label, data: s.data, borderColor: PALETTE[i % PALETTE.length],
        pointRadius: 0, borderWidth: 1.6, tension: 0.25 })) },
      options: {
        animation: false, responsive: true,
        interaction: { mode: "nearest", intersect: false },
        scales: {
          x: { type: "linear", min: sysSince, ticks: { callback: tsFmt, maxTicksLimit: 8, color: "#8a93a6" }, grid: { color: "#232a38" } },
          y: { beginAtZero: true, ticks: { color: "#8a93a6" }, grid: { color: "#232a38" } } },
        plugins: { legend: { display: series.length > 1, labels: { boxWidth: 10, color: "#c6ccd8" } } } } });
  };
  mk("#ch-cpu", [{ label: "cpu %", data: pts.filter((p) => p.cpu != null).map((p) => ({ x: p.ts, y: p.cpu })) }]);
  mk("#ch-mem", [{ label: "mem %", data: pts.filter((p) => p.mem_pct != null).map((p) => ({ x: p.ts, y: p.mem_pct })) }]);
  // temperature: overall max + top 3 individual sensors in range
  const counts = {};
  pts.forEach((p) => (p.sensors || []).forEach((s) => { counts[s.name] = (counts[s.name] || 0) + 1; }));
  const top = Object.keys(counts).sort((a, b) => counts[b] - counts[a]).slice(0, 3);
  const tempSeries = [{ label: "max", data: pts.filter((p) => p.temp_max != null).map((p) => ({ x: p.ts, y: p.temp_max })) }];
  top.forEach((nm) => tempSeries.push({ label: nm, data: pts.map((p) => {
    const s = (p.sensors || []).find((x) => x.name === nm);
    return s ? { x: p.ts, y: s.c } : null; }).filter(Boolean) }));
  mk("#ch-temp", tempSeries);
  mk("#ch-net", [{ label: "rx", data: pts.filter((p) => p.net_rx_kbps != null).map((p) => ({ x: p.ts, y: p.net_rx_kbps })) },
                 { label: "tx", data: pts.filter((p) => p.net_tx_kbps != null).map((p) => ({ x: p.ts, y: p.net_tx_kbps })) }]);
}

$$(".filter.hours").forEach((el) => el.addEventListener("click", () => {
  $$(".filter.hours").forEach((x) => x.classList.remove("active"));
  el.classList.add("active");
  renderCharts(parseFloat(el.dataset.h));
}));

function updateTiles(m) {
  $("#sys-tiles").innerHTML = `
    <div class="tile"><b>${fmtN(m.cpu)}%</b><span>CPU</span></div>
    <div class="tile"><b>${fmtN(m.mem_pct)}%</b><span>RAM ${m.mem_used_mb ?? ""}/${m.mem_total_mb ?? "?"} MB</span></div>
    <div class="tile"><b>${m.temp_max != null ? fmtN(m.temp_max) + "°C" : "—"}</b><span>hottest sensor</span></div>
    <div class="tile"><b>${fmtN(m.disk_pct)}%</b><span>disk used (max fs)</span></div>
    <div class="tile"><b>${fmtN(m.net_rx_kbps, 0)} kb/s</b><span>net in</span></div>
    <div class="tile"><b>${fmtN(m.net_tx_kbps, 0)} kb/s</b><span>net out</span></div>
    <div class="tile"><b>${m.load1 != null ? fmtN(m.load1, 2) : "—"}</b><span>load 1m</span></div>
    <div class="tile"><b>${fmtUp(m.uptime_sec)}</b><span>uptime since boot</span></div>`;
  const sens = m.sensors || [];
  $("#sys-sensors-body").innerHTML = sens.length
    ? sens.map((s) => `<span class="pill">${esc(s.name)} <b>${s.c}°C</b></span>`).join(" ")
    : "no temperature sensors reported by this host";
}

function pushLive(m) {
  updateTiles(m);
  for (const [id, chart] of Object.entries(sysCharts)) {
    if (id === "#ch-cpu" && m.cpu != null) chart.data.datasets[0].data.push({ x: m.ts, y: m.cpu });
    if (id === "#ch-mem" && m.mem_pct != null) chart.data.datasets[0].data.push({ x: m.ts, y: m.mem_pct });
    if (id === "#ch-net") {
      chart.data.datasets[0].data.push({ x: m.ts, y: m.net_rx_kbps ?? 0 });
      chart.data.datasets[1].data.push({ x: m.ts, y: m.net_tx_kbps ?? 0 });
    }
    if (id === "#ch-temp") {
      if (m.temp_max != null) chart.data.datasets[0].data.push({ x: m.ts, y: m.temp_max });
      chart.data.datasets.slice(1).forEach((ds) => {
        const s = (m.sensors || []).find((x) => x.name === ds.label);
        if (s) ds.data.push({ x: m.ts, y: s.c });
      });
    }
    const cutoff = Date.now() / 1000 - sysHours * 3600;
    chart.data.datasets.forEach((ds) => { ds.data = ds.data.filter((p) => p.x >= cutoff); });
    chart.options.scales.x.min = cutoff;
    chart.update("none");
  }
}

async function loadSysSmart(id) {
  const snap = await api(`/api/systems/${id}/smart`);
  if (!snap.data) return;
  $("#smart-ts").textContent = `snapshot ${fmtTime(snap.ts)} · refreshed every 6h`;
  const d = snap.data;
  const sector = (dd, nm) => { const a = (dd.attrs || []).find((z) => z.name === nm); return a ? a.raw_i ?? a.raw : "0"; };
  $("#sys-smart-body").innerHTML = `
    <table><tr><th>Device</th><th>Model</th><th>Serial</th><th>Size</th><th>Health</th>
      <th>Temp</th><th>Power-on</th><th>Wear</th><th>Realloc</th><th>Pending</th></tr>
    ${(d.disks || []).map((dd) => `<tr>
      <td>${esc(dd.name)}</td><td>${esc(dd.model || "")}</td><td class="muted">${esc(dd.serial || "")}</td>
      <td>${esc(dd.size || "")}</td>
      <td>${dd.smart ? `<span class="badge ${dd.health === "PASSED" ? "completed" : dd.health === "FAILED" ? "error" : ""}">${esc(dd.health || "?")}</span>` : '<span class="muted">n/a</span>'}</td>
      <td>${dd.temp_c != null ? dd.temp_c + "°C" : "—"}</td>
      <td>${dd.power_on_hours != null ? dd.power_on_hours + "h" : "—"}</td>
      <td>${dd.wear_pct != null ? dd.wear_pct + "%" : "—"}</td>
      <td>${sector(dd, "Reallocated_Sector_Ct")}</td>
      <td>${sector(dd, "Current_Pending_Sector")}</td></tr>`).join("")}</table>
    ${(d.temps || []).length ? `<div style="margin-top:.5rem">${d.temps.map((t) => `<span class="pill">${esc(t.name)} <b>${t.c}°C</b></span>`).join(" ")}</div>` : ""}
    ${(d.disks || []).some((x) => !x.smart) ? `<p class="muted" style="margin-top:.4rem">Devices without SMART: virtual disks (ZFS zvols, qemu) normally report none; physical disks need smartmontools on the host.</p>` : ""}`;
}

async function loadSysDocker(id) {
  let snap;
  try { snap = await api(`/api/systems/${id}/docker`); } catch { return; }
  const body = $("#sys-docker-body");
  const ts = $("#docker-ts");
  if (!snap || !snap.ts) { body.innerHTML = "no docker snapshot yet — checked every ~30s while monitoring"; ts.textContent = ""; return; }
  ts.textContent = `snapshot ${fmtTime(snap.ts)} · refreshed every ~30s`;
  const daemon = snap.daemon;
  const chip = { up: "badge completed", down: "badge error", noperm: "badge", absent: "" }[daemon] || "badge";
  const label = { up: "daemon up", down: "DAEMON DOWN", noperm: "no permission to query docker", absent: "docker not installed" }[daemon] || daemon;
  let html = `<span class="${chip}">${esc(label)}</span>`;
  if (snap.version) html += ` <span class="pill">v${esc(snap.version)}</span>`;
  const cts = snap.containers || [];
  if (cts.length) {
    const stChip = (st) => st === "running" ? "completed" : (["exited", "dead"].includes(st) ? "error" : "");
    html += `<table style="margin-top:.5rem"><tr><th>Container</th><th>State</th><th>Status</th></tr>` +
      cts.map((c) => `<tr><td>${esc(c.name)}</td>` +
        `<td><span class="badge ${stChip(c.state)}">${esc(c.state)}</span></td>` +
        `<td class="muted">${esc(c.status)}</td></tr>`).join("") + `</table>`;
  } else if (daemon === "up") {
    html += `<p class="muted" style="margin-top:.4rem">No containers on this host.</p>`;
  }
  body.innerHTML = html;
}

$("#back-systems").addEventListener("click", () => show("systems"));
$("#sys-reconnect").addEventListener("click", async () => {
  await api(`/api/systems/${currentSys}/reconnect`, { method: "POST" });
});
$("#sys-toggle").addEventListener("click", async () => {
  const r = await api(`/api/systems/${currentSys}/toggle`, { method: "POST" });
  $("#sys-toggle").textContent = r.enabled ? "Pause" : "Resume";
});
$("#sys-del").addEventListener("click", async () => {
  if (!confirm("Stop monitoring and delete this system?")) return;
  await api(`/api/systems/${currentSys}`, { method: "DELETE" });
  show("systems");
});

/* ---------------- patches (OS + Docker updates) ---------------- */
let patchTimer = null, patchRendering = false, patchRows = [];
function stopPatches() { if (patchTimer) { clearInterval(patchTimer); patchTimer = null; } }

const fmtAgo = (t) => {
  if (!t) return "never";
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};
const updateChip = (u) =>
  u === "available" ? '<span class="badge error">update</span>'
  : u === "current" ? '<span class="badge completed">current</span>'
  : u === "local" ? '<span class="muted">local build</span>'
  : '<span class="muted">unknown</span>';

async function loadPatches() {
  stopPatches();
  await renderPatches();
  patchTimer = setInterval(() => {
    if ($("#view-patches").classList.contains("hidden")) { stopPatches(); return; }
    renderPatches();
  }, 6000);
}

async function renderPatches() {
  if (patchRendering) return;
  patchRendering = true;
  let rows;
  try { rows = await api("/api/patches"); }
  catch (err) { patchRendering = false; $("#patch-note").textContent = err.message; return; }
  patchRows = rows;
  // keep open <details> panels open across re-renders
  const openKeys = new Set([...$$("#patches-grid details[data-dkey]")]
    .filter((d) => d.open).map((d) => d.dataset.dkey));
  const enabled = rows.filter((r) => r.system.enabled);
  const withData = enabled.filter((r) => r.patch && r.patch.ts);
  const needs = withData.filter((r) => r.patch.pending_count > 0 || r.patch.reboot_required);
  const reboots = withData.filter((r) => r.patch.reboot_required);
  $("#patch-summary").innerHTML =
    `${enabled.length} systems · ${withData.length - needs.length} up to date · ` +
    `<b>${needs.length}</b> need updates · ${reboots.length} reboot pending · auto re-check every 6h`;
  $("#patches-grid").innerHTML = rows.map(patchCard).join("");
  $$("#patches-grid details[data-dkey]").forEach((d) => {
    if (openKeys.has(d.dataset.dkey)) d.open = true;
  });
  bindPatchActions();
  patchRendering = false;
}

function patchCard(r) {
  const s = r.system, p = r.patch;
  if (!s.enabled) {
    return `<div class="syscard off">
      <div class="syscard-head"><span class="dot"></span><b>${esc(s.name)}</b>
        <span class="muted">${esc(s.host)}</span></div>
      <div class="muted syscard-sub">monitoring paused — patch checks skipped</div>
    </div>`;
  }
  if (!p || !p.ts) {
    return `<div class="syscard">
      <div class="syscard-head"><span class="dot warn"></span><b>${esc(s.name)}</b>
        <span class="muted">${esc(s.host)}</span></div>
      <div class="syscard-stats"><span class="muted">not checked yet</span></div>
      <div class="patch-actions">
        <button class="btn small" data-pact="check" data-sid="${esc(s.id)}">Check now</button>
      </div>
    </div>`;
  }
  const jobState = p.job_state || "";
  const isBusy = ["checking", "installing", "pulling"].includes(jobState);
  const err = p.error && !isBusy;
  const dot = err ? "bad" : ((p.reboot_required || p.pending_count > 0) ? "warn" : "ok");
  const imgs = p.images || [];
  const imgUpdates = imgs.filter((i) => i.update === "available").length;
  const dk = p.dk_state === "up"
    ? `Docker <b>v${esc(p.dk_version)}</b>${p.dk_engine_update ? ' <span class="badge error">engine update</span>' : ""}`
    : p.dk_state === "noperm" ? 'Docker <span class="muted">no permission</span>'
    : p.dk_state === "down" ? 'Docker <span class="err">daemon down</span>'
    : 'Docker <span class="muted">not installed</span>';
  const jobBanner = isBusy
    ? `<div class="patch-job busy">⏳ ${esc(p.job_msg || jobState)}…</div>`
    : jobState === "failed"
    ? `<div class="patch-job failed">✖ ${esc(p.job_msg || "job failed")}</div>`
    : (jobState === "done" && p.job_msg)
    ? `<div class="patch-job ok">✔ ${esc(p.job_msg)} <span class="muted">(${fmtAgo(p.job_ts)})</span></div>`
    : "";
  const outputBlock = p.job_output
    ? `<details data-dkey="${esc(s.id)}:out"><summary class="muted">job output</summary>
       <pre class="jobout">${esc(p.job_output)}</pre></details>` : "";
  const pendBlock = (p.sample || []).length
    ? `<details data-dkey="${esc(s.id)}:pk">
        <summary class="muted">pending updates (${p.pending_count}${p.security_count ? `, ${p.security_count} security` : ""}) via ${esc(p.pm)}</summary>
        <table><tr><th>Package</th><th>From</th><th>To</th><th>Sec</th></tr>
        ${p.sample.map((u) => `<tr><td>${esc(u.name)}</td><td class="muted">${esc(u.from || "—")}</td>
          <td>${esc(u.to || "—")}</td><td>${u.sec ? '<span class="sev sev-high">sec</span>' : ""}</td></tr>`).join("")}
        ${p.pending_count > p.sample.length ? `<tr><td colspan=4 class="muted">… ${p.pending_count - p.sample.length} more</td></tr>` : ""}
        </table></details>` : "";
  const imgBlock = imgs.length
    ? `<details data-dkey="${esc(s.id)}:img">
        <summary class="muted">docker images (${imgs.length}${imgUpdates ? `, <b>${imgUpdates} update${imgUpdates > 1 ? "s" : ""}</b>` : ""})</summary>
        <table><tr><th>Image</th><th>Age</th><th>Update</th></tr>
        ${imgs.map((i) => `<tr><td>${esc(i.image)}</td>
          <td class="muted">${i.age_days != null ? i.age_days + "d" : "—"}</td>
          <td>${updateChip(i.update)}</td></tr>`).join("")}</table></details>` : "";
  return `<div class="syscard">
    <div class="syscard-head"><span class="dot ${dot}"></span><b>${esc(s.name)}</b>
      <span class="muted">${esc(s.host)}</span></div>
    <div class="syscard-stats">
      <span title="Pending OS updates">OS <b>${p.pending_count}</b>${p.security_count ? ` <span class="err">(${p.security_count} sec)</span>` : ""}</span>
      ${p.reboot_required ? `<span class="err" title="${esc(p.reboot_reason || "")}">⟳ reboot required</span>` : ""}
      <span>${dk}</span>
      ${imgs.length ? `<span>images <b>${imgs.length}</b>${imgUpdates ? ` · <b class="err">${imgUpdates} update${imgUpdates > 1 ? "s" : ""}</b>` : ""}</span>` : ""}
    </div>
    <div class="muted syscard-sub">${esc(s.os_name || "")} · ${esc(p.pm || "?")} · checked ${fmtAgo(p.ts)}${err ? ` · <span class="err">${esc(p.error)}</span>` : ""}</div>
    ${jobBanner}${outputBlock}
    <div class="patch-actions">
      <button class="btn small" data-pact="check" data-sid="${esc(s.id)}" ${isBusy ? "disabled" : ""}>Check</button>
      <button class="btn small" data-pact="install" data-sid="${esc(s.id)}" ${isBusy || !p.pending_count ? "disabled" : ""}
        title="${p.pending_count ? "run the distro package upgrade on the host (reboot NOT automatic)" : "nothing pending"}">Install updates</button>
      <button class="btn small" data-pact="pull" data-sid="${esc(s.id)}" ${isBusy || !imgUpdates ? "disabled" : ""}
        title="${imgUpdates ? "pull images with available updates (containers NOT restarted)" : "no image updates detected"}">Pull images</button>
    </div>
    ${pendBlock}${imgBlock}
  </div>`;
}

function bindPatchActions() {
  $$("#patches-grid [data-pact]").forEach((b) => b.addEventListener("click", async () => {
    const sid = b.dataset.sid, act = b.dataset.pact;
    const row = patchRows.find((r) => r.system.id === sid) || {};
    const name = row.system.name || sid;
    if (act === "install") {
      const n = (row.patch || {}).pending_count || 0;
      if (!confirm(`Install ${n} pending update(s) on ${name}?\nThis runs the distro package manager as root on that host. A reboot is NOT performed automatically.`)) return;
    }
    if (act === "pull") {
      if (!confirm(`Pull image updates on ${name}?\nContainers are NOT restarted automatically.`)) return;
    }
    b.disabled = true;
    try {
      await api(`/api/systems/${sid}/patch/${act}`, { method: "POST" });
      $("#patch-note").textContent = "";
    } catch (err) { $("#patch-note").textContent = err.message; }
    renderPatches();
  }));
}

$("#patch-check-all").addEventListener("click", async () => {
  const btn = $("#patch-check-all");
  btn.disabled = true;
  $("#patch-note").textContent = "";
  try {
    const rows = patchRows.length ? patchRows : await api("/api/patches");
    for (const r of rows) {
      if (!r.system.enabled) continue;
      try { await api(`/api/systems/${r.system.id}/patch/check`, { method: "POST" }); }
      catch (err) { /* busy or gone — skip this one */ }
    }
    $("#patch-note").textContent = "checking all systems — results stream in below";
  } finally { btn.disabled = false; }
  renderPatches();
});

/* ---------------- inference engines ---------------- */
let llmTimer = null, llmChartTimer = null, llmCharts = {}, llmHours = 1, llmEngines = [];
const llmColor = (id) => PALETTE[llmEngines.findIndex((e) => e.id === id) % PALETTE.length];
function stopLlm() {
  if (llmTimer) { clearInterval(llmTimer); llmTimer = null; }
  if (llmChartTimer) { clearInterval(llmChartTimer); llmChartTimer = null; }
  Object.values(llmCharts).forEach((c) => c.destroy());
  llmCharts = {};
}
const gib = (v) => v == null ? "—" : fmtN(v / 1073741824, 1) + " GiB";
const fmtBig = (v) => v == null ? "—" : (v >= 1e6 ? fmtN(v / 1e6, 2) + "M" : v >= 1e3 ? fmtN(v / 1e3, 1) + "k" : v);

async function loadLlm() {
  llmEngines = (await api("/api/llm/engines")).engines;
  renderLlmCards();
  await renderLlmCharts(llmHours);
  llmTimer = setInterval(async () => {
    try { llmEngines = (await api("/api/llm/engines")).engines; renderLlmCards(); } catch {}
  }, 5000);
  llmChartTimer = setInterval(() => renderLlmCharts(llmHours), 60000);
  $("#llm-live-note").textContent = "live · 10s samples · 24h full resolution, 30d hourly";
}

function renderLlmCards() {
  $("#llm-cards").innerHTML = llmEngines.map((e) => {
    const m = e.last || {}, up = m.up === 1;
    const pct = (a, b) => (a != null && b) ? fmtN(a * 100 / b) + "%" : "—";
    const note = m.note ? ` · <span class="err">${esc(m.note)}</span>` : "";
    const rm = (me && me.role === "admin")
      ? ` <button class="btn" data-rm-engine="${esc(e.id)}" style="padding:.1rem .5rem;font-size:.72rem;margin-left:.5rem" title="Remove engine from Sentry monitoring">✕ remove</button>`
      : "";
    return `<div class="syscard">
      <div class="syscard-head"><span class="dot ${up ? "up" : "down"}"></span><b>${esc(e.label)}</b>
        <span class="muted" style="margin-left:auto">${esc(m.service || "…")} :${m.port || "—"}${e.active_port ? "" : " (down)"}</span>${rm}</div>
      <div class="syscard-stats">
        <span title="Model in use">🤖 <b>${esc(m.model || "—")}</b></span>
        <span title="Engine state">${m.busy ? "🔴 busy" : "🟢 idle"}${m.queued ? ` · q${m.queued}` : ""}</span>
        <span title="tok/s (last bench probe)">⚡ <b>${m.tok_s != null ? fmtN(m.tok_s) + " tok/s" : "—"}</b></span>
        <span title="Tokens today (generated/prompt)">tok ${fmtBig(e.tokens_today?.gen)}/${fmtBig(e.tokens_today?.prompt)}</span>
        <span title="GPU utilisation">GPU <b>${m.gpu_util != null ? fmtN(m.gpu_util) + "%" : "—"}</b> · VRAM ${pct(m.gpu_vram_used, m.gpu_vram_total)} (${gib(m.gpu_vram_used)})</span>
        <span title="VM CPU / RAM (PVE)">CPU <b>${m.cpu != null ? fmtN(m.cpu) + "%" : "—"}</b> · RAM ${pct(m.mem_used, m.mem_total)}</span>
        <span title="Disk used (largest filesystem)">Disk <b>${pct(m.disk_used, m.disk_total)}</b></span>
        <span title="Tokens 30d">30d ${fmtBig(e.tokens_30d?.gen)} gen</span>
      </div>
      <div class="muted syscard-sub">${esc(e.subtitle || "")} · ${esc(m.model || "")} · ${esc(m.service || "")}${note}</div>
    </div>`;
  }).join("") || `<p class="muted">No engines configured.</p>`;
  $$("#llm-cards button[data-rm-engine]").forEach((b) =>
    b.addEventListener("click", async () => {
      const id = b.dataset.rmEngine;
      if (!confirm(`Remove engine "${id}" from Sentry monitoring?`)) return;
      try {
        await api("/api/llm/registry/" + encodeURIComponent(id), { method: "DELETE" });
        llmEngines = (await api("/api/llm/engines")).engines;
        renderLlmCards();
      } catch (e) { alert(e.message || e); }
    }));
}

async function renderLlmCharts(hours) {
  llmHours = hours;
  const r = await api(`/api/llm/metrics?hours=${hours}`);
  const since = Date.now() / 1000 - hours * 3600;
  const tsFmt = (v) => {
    const d = new Date(v * 1000);
    return hours > 24 ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
                      : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  };
  const raw = Object.values(r.engines)[0]?.raw;
  const yv = (p, field) => {
    if (raw) {
      switch (field) {
        case "tok": return p.tok_s;
        case "gpu": return p.gpu_util;
        case "vram": return (p.gpu_vram_used != null && p.gpu_vram_total) ? p.gpu_vram_used * 100 / p.gpu_vram_total : null;
        case "cpu": return p.cpu;
        case "mem": return (p.mem_used != null && p.mem_total) ? p.mem_used * 100 / p.mem_total : null;
        case "disk": return (p.disk_used != null && p.disk_total) ? p.disk_used * 100 / p.disk_total : null;
      }
    } else {
      switch (field) {
        case "tok": return p.tok_s_avg;
        case "gpu": return p.gpu_avg;
        case "vram": return p.vram_avg;
        case "cpu": return p.cpu_avg;
        case "mem": return p.mem_avg;
      }
    }
    return null;
  };
  const mk = (canvasId, series) => {
    if (llmCharts[canvasId]) llmCharts[canvasId].destroy();
    llmCharts[canvasId] = new Chart($(canvasId), {
      type: "line",
      data: { datasets: series.filter((s) => s.data.length).map((s) => ({
        label: s.label, data: s.data, borderColor: s.color,
        pointRadius: 0, borderWidth: 1.6, tension: 0.25 })) },
      options: {
        animation: false, responsive: true,
        interaction: { mode: "nearest", intersect: false },
        scales: {
          x: { type: "linear", min: since, ticks: { callback: tsFmt, maxTicksLimit: 8, color: "#8a93a6" }, grid: { color: "#232a38" } },
          y: { beginAtZero: true, ticks: { color: "#8a93a6" }, grid: { color: "#232a38" } } },
        plugins: { legend: { display: true, labels: { boxWidth: 10, color: "#c6ccd8" } } } } });
  };
  for (const [canvasId, field] of Object.entries({
      "#llm-toks": "tok", "#llm-gpu": "gpu", "#llm-vram": "vram",
      "#llm-cpu": "cpu", "#llm-mem": "mem", "#llm-disk": "disk" })) {
    mk(canvasId, Object.entries(r.engines).map(([hid, o]) => ({
      label: hid, color: llmColor(hid),
      data: o.points.filter((p) => yv(p, field) != null).map((p) => ({ x: p.ts, y: yv(p, field) }))
    })));
  }
  // stacked token bars: generated vs prompt per bucket (hourly, or 30 min in raw views)
  const bucket = hours > 24 ? 3600 : 1800;
  const seen = new Set();
  const datasets = [];
  Object.entries(r.engines).forEach(([hid, o]) => {
    const gk = raw ? "gen_delta" : "gen_sum", pk = raw ? "prompt_delta" : "prompt_sum";
    const agg = {};
    o.points.forEach((p) => {
      const b = Math.floor(p.ts / bucket) * bucket;
      agg[b] = agg[b] || { g: 0, p: 0 };
      agg[b].g += p[gk] || 0; agg[b].p += p[pk] || 0;
      seen.add(b);
    });
    datasets.push({ label: `${hid} gen`, agg, key: "g", color: llmColor(hid) });
    datasets.push({ label: `${hid} prompt`, agg, key: "p", color: llmColor(hid) + "88" });
  });
  const buckets = [...seen].sort((a, b) => a - b);
  if (llmCharts["#llm-tokenbars"]) llmCharts["#llm-tokenbars"].destroy();
  llmCharts["#llm-tokenbars"] = new Chart($("#llm-tokenbars"), {
    type: "bar",
    data: { labels: buckets.map(tsFmt),
      datasets: datasets.map((d) => ({ label: d.label, data: buckets.map((b) => d.agg[b]?.[d.key] || 0),
                                       backgroundColor: d.color, stack: "tok" })) },
    options: { animation: false, responsive: true,
      scales: { x: { stacked: true, ticks: { maxTicksLimit: 12, color: "#8a93a6" }, grid: { color: "#232a38" } },
                y: { stacked: true, beginAtZero: true, ticks: { color: "#8a93a6" }, grid: { color: "#232a38" } } },
      plugins: { legend: { labels: { boxWidth: 10, color: "#c6ccd8" } } } } });
}

$$(".filter.llm-hours").forEach((el) => el.addEventListener("click", () => {
  $$(".filter.llm-hours").forEach((x) => x.classList.remove("active"));
  el.classList.add("active");
  renderLlmCharts(parseFloat(el.dataset.h));
}));

$("#llm-probe-now").addEventListener("click", async () => {
  const btn = $("#llm-probe-now");
  btn.disabled = true; btn.textContent = "⏳ benching…";
  const results = await Promise.allSettled(llmEngines.map((e) =>
    api(`/api/llm/probe/${e.id}`, { method: "POST" })));
  btn.disabled = false; btn.textContent = "⚡ Bench both now";
  $("#llm-live-note").textContent = results.map((r, i) =>
    r.status === "fulfilled"
      ? `${llmEngines[i].label}: ${fmtN(r.value.tok_s)} tok/s in ${r.value.probe_ms} ms`
      : `${llmEngines[i].label}: ${r.reason.message}`).join("   ·   ");
  llmEngines = (await api("/api/llm/engines")).engines;
  renderLlmCards();
  renderLlmCharts(llmHours);
});

/* ---------------- alerts (failure notifications) ---------------- */
let alTimer = null, alBound = false;
function stopAlerts() {
  if (alTimer) { clearInterval(alTimer); alTimer = null; }
}

async function loadAlerts() {
  const [cfg, list] = await Promise.all([api("/api/alerts/config"), api("/api/alerts?limit=100")]);
  $("#al-enabled").checked = cfg.enabled;
  $("#al-repeat").value = cfg.repeat_hours;
  $("#al-tg-status").innerHTML = cfg.telegram_set
    ? `Telegram configured — chat ${esc(cfg.chat_id || "?")}${cfg.enabled ? "" : " · alerts currently DISABLED"}`
    : `Telegram NOT configured — set the bot token + chat id (Alerts settings live in data/notify.json on the server)`;
  $("#alerts-list").innerHTML = alertsTable(list);
  if (!alBound) {
    alBound = true;
    $("#al-save").addEventListener("click", async () => {
      $("#al-msg").className = "err"; $("#al-msg").textContent = "";
      try {
        await api("/api/alerts/config", { method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled: $("#al-enabled").checked,
            repeat_hours: parseFloat($("#al-repeat").value) }) });
        $("#al-msg").className = "ok"; $("#al-msg").textContent = "saved";
        loadAlerts();
      } catch (err) { $("#al-msg").textContent = err.message; }
    });
    $("#al-test").addEventListener("click", async () => {
      $("#al-msg").className = "err"; $("#al-msg").textContent = "";
      $("#al-test").disabled = true;
      try {
        const r = await api("/api/alerts/test", { method: "POST" });
        if (r.ok) { $("#al-msg").className = "ok"; $("#al-msg").textContent = "test message sent — check Telegram"; }
        else { $("#al-msg").textContent = `failed: ${r.error}`; }
      } catch (err) { $("#al-msg").textContent = err.message; }
      $("#al-test").disabled = false;
    });
  }
  alTimer = setInterval(async () => {
    if ($("#view-alerts").classList.contains("hidden")) { stopAlerts(); return; }
    try { $("#alerts-list").innerHTML = alertsTable(await api("/api/alerts?limit=100")); } catch {}
  }, 10000);
}

function alertsTable(list) {
  if (!list.length) return `<p class="muted">No alerts yet — failures (host down, reboot, docker daemon, container state changes) will appear here and on Telegram.</p>`;
  return `<table><tr><th>When</th><th>System</th><th>Component</th><th>Sev</th><th>Message</th><th>Sent</th></tr>` +
    list.map((a) => `<tr>
      <td class="muted">${fmtTime(a.ts)}</td>
      <td>${esc(a.system_name || a.system_id || "—")}</td>
      <td class="muted">${esc(a.component === "host" ? "host" : a.component === "docker" ? "docker" : a.component)}</td>
      <td>${sevChip(a.severity === "crit" ? "critical" : a.severity === "warn" ? "high" : "info")}</td>
      <td>${esc(a.message)}</td>
      <td>${a.notified ? "✔" : `<span class="muted" title="${esc(a.notify_error || "not sent")}">✖</span>`}</td>
    </tr>`).join("") + "</table>";
}

/* ---------------- user access ---------------- */
let me = null;

async function loadMe() {
  try {
    me = await api("/api/me");
  } catch (e) {
    me = null;
  }
  if (me) {
    $("#userchip").style.display = "";
    $("#userchip-name").textContent = `\u{1F464} ${me.username} \u00b7 ${me.role}`;
    if (me.must_change) show("users");
  }
}

$("#userchip-logout").addEventListener("click", async (e) => {
  e.preventDefault();
  try { await api("/logout", { method: "POST" }); } catch (err) {}
  window.location = "/login";
});

async function loadUsers() {
  try {
    const d = await api("/api/users");
    renderUsers(d.users || []);
  } catch (e) {
    $("#users-table").innerHTML = `<p class="err">${esc(e.message || e)}</p>`;
  }
}

function renderUsers(users) {
  const banner = $("#must-change-banner");
  if (banner) banner.style.display = (me && me.must_change) ? "" : "none";
  const isAdmin = !!(me && me.role === "admin");
  const rows = users.map((u) => {
    const badge = u.must_change ? ' <span class="badge error">TEMP PW</span>' : "";
    const acts = (isAdmin && u.username !== (me && me.username))
      ? ` <button class="btn" data-setpw="${esc(u.username)}" style="padding:.1rem .5rem;font-size:.72rem">set password</button>` +
        ` <button class="btn" data-deluser="${esc(u.username)}" style="padding:.1rem .5rem;font-size:.72rem">delete</button>`
      : "";
    return `<tr><td><b>${esc(u.username)}</b>${badge}</td><td>${esc(u.role)}</td>
      <td class="muted">${u.created_at ? fmtTime(u.created_at) : "\u2014"}</td>
      <td class="muted">${u.last_login ? fmtTime(u.last_login) : "never"}</td><td>${acts}</td></tr>`;
  }).join("");
  $("#users-table").innerHTML =
    `<table><tr><th>User</th><th>Role</th><th>Created</th><th>Last login</th><th></th></tr>${rows}</table>` +
    (isAdmin ? "" : `<p class="muted">Only admins can add or remove accounts \u2014 you can change your own password on the right.</p>`);
  $$("#users-table button[data-setpw]").forEach((b) => b.addEventListener("click", async () => {
    const name = b.dataset.setpw;
    const np = prompt(`New password for "${name}" (min 8 characters):`);
    if (!np) return;
    try {
      await api(`/api/users/${encodeURIComponent(name)}/password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pw: np }),
      });
      loadUsers();
    } catch (e) { alert(e.message || e); }
  }));
  $$("#users-table button[data-deluser]").forEach((b) => b.addEventListener("click", async () => {
    const name = b.dataset.deluser;
    if (!confirm(`Delete user "${name}"?`)) return;
    try {
      await api("/api/users/" + encodeURIComponent(name), { method: "DELETE" });
      loadUsers();
    } catch (e) { alert(e.message || e); }
  }));
}

$("#u-add").addEventListener("click", async () => {
  const msg = $("#u-add-msg");
  msg.textContent = "";
  try {
    await api("/api/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("#u-new-name").value.trim(),
                             pw: $("#u-new-pw").value,
                             role: $("#u-new-role").value }),
    });
    $("#u-new-name").value = "";
    $("#u-new-pw").value = "";
    msg.style.color = "#3fb950";
    msg.textContent = "user added \u2714";
    loadUsers();
  } catch (e) { msg.textContent = e.message || e; }
});

$("#u-my-save").addEventListener("click", async () => {
  const msg = $("#u-my-msg");
  msg.textContent = "";
  if (!me) return;
  try {
    await api(`/api/users/${encodeURIComponent(me.username)}/password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pw: $("#u-my-pw").value }),
    });
    msg.style.color = "#3fb950";
    msg.textContent = "password changed \u2714";
    $("#u-my-pw").value = "";
    me.must_change = false;
    loadUsers();
  } catch (e) { msg.textContent = e.message || e; }
});

/* Add-engine modal (opened from the "＋ Add engine" link on the Inference page) */
function openEngineModal() {
  $("#modal-body").innerHTML = `
    <h2>Add engine</h2>
    <p class="muted" style="font-size:.85rem;margin:.1rem 0 .9rem">Admin — monitored over HTTP/SSH; remove a card with ✕.</p>
    <form class="form" id="eng-form" onsubmit="return false">
      <div class="row">
        <label>Engine id <input id="eng-id" placeholder="e.g. my-engine"></label>
        <label>Label <input id="eng-label" placeholder="display name"></label>
        <label>Subtitle <input id="eng-sub" placeholder="e.g. RTX 4090"></label>
      </div>
      <div class="row">
        <label>Host (engine HTTP) <input id="eng-host" placeholder="e.g. myengine.local"></label>
        <label>SSH host (GPU/disk) <input id="eng-ssh" placeholder="e.g. 192.168.1.x"></label>
        <label>GPU <select id="eng-gpu"><option value="none">none</option><option value="nvidia">nvidia</option><option value="amd">amd</option></select></label>
      </div>
      <div class="row">
        <label>Engine port(s) <input id="eng-ports" placeholder="8080 (comma-separated)"></label>
        <label>API key env var <input id="eng-keyenv" placeholder="optional, e.g. MYENGINE_API_KEY"></label>
        <span></span>
      </div>
      <div class="row"><button class="btn primary" id="eng-add" type="button">Add engine</button><span id="eng-add-msg" style="font-size:.8rem"></span></div>
    </form>`;
  $("#modal").classList.remove("hidden");
  $("#eng-add").addEventListener("click", submitEngine);
}

async function submitEngine() {
  const msg = $("#eng-add-msg");
  msg.textContent = "";
  const ports = ($("#eng-ports").value || "").split(",")
    .map((x) => parseInt(x.trim(), 10))
    .filter((n) => n > 0 && n < 65536);
  const keyenv = ($("#eng-keyenv").value || "").trim();
  try {
    await api("/api/llm/registry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: $("#eng-id").value.trim(),
        label: $("#eng-label").value.trim(),
        subtitle: $("#eng-sub").value.trim(),
        host: $("#eng-host").value.trim(),
        ssh_host: $("#eng-ssh").value.trim(),
        gpu: $("#eng-gpu").value,
        ports: ports.map((p) => ({ port: p, key_env: keyenv })),
        pve: {},
      }),
    });
    closeModal();
    try { llmEngines = (await api("/api/llm/engines")).engines; renderLlmCards(); } catch (e) {}
  } catch (e) { msg.textContent = e.message || e; }
}

$("#eng-add-open").addEventListener("click", (e) => { e.preventDefault(); openEngineModal(); });

loadMe().then(() => loadDashboard());
