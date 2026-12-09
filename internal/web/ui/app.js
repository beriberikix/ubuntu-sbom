"use strict";
const $ = (s) => document.querySelector(s);
const SEV = ["critical", "high", "medium", "low", "negligible", "unknown"];
const LIMIT = 500;
let R = null; // current report
let current = "latest";

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function sev(s) { s = s || "unknown"; return `<span class="sev ${esc(s)}">${esc(s)}</span>`; }
function pills(counts) {
  if (!counts) return "";
  return `<span class="pills">${SEV.filter((s) => counts[s]).map((s) => `<span class="sev ${s}" title="${s}">${counts[s]}</span>`).join("")}</span>`;
}
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}
function banner(msg, err) {
  const b = $("#banner");
  b.hidden = !msg; b.textContent = msg || ""; b.classList.toggle("err", !!err);
}

// ---- tabs -----------------------------------------------------------------
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".tabs button").forEach((x) => x.setAttribute("aria-selected", x === b));
  document.querySelectorAll("[data-panel]").forEach((p) => (p.hidden = p.dataset.panel !== b.dataset.tab));
}));

// ---- rendering --------------------------------------------------------------
function renderHeader() {
  const h = R.host;
  const s = R.subject;
  let title = h ? `${s.name} · ${h.os.prettyName} · ${h.variant}` : `${s.kind} ${s.name} ${s.version || ""}`;
  $("#subject").textContent = `${title} · scanned ${new Date(R.generatedAt).toLocaleString()}`;
}

function renderCards() {
  const sm = R.summary, v = sm.vulnerabilities;
  const total = v ? Object.values(v).reduce((a, b) => a + b, 0) : null;
  const cards = [
    [sm.packages, "packages"],
    [sm.snaps || "–", "snaps"],
    [total ?? "–", total === null ? "vulnerabilities not checked" : `distinct vulnerabilities ${pills(v)}`],
    [total === null ? "–" : (sm.fixable || 0), `have a fix${sm.fixableBy ? `<br><small>${[["os", R.host ? "apt upgrade" : "Ubuntu packages"], ["snaps", "inside snaps"], ["other", "other software"]].filter(([k]) => sm.fixableBy[k]).map(([k, l]) => `${sm.fixableBy[k]} ${l}`).join(" · ")}</small>` : ""}`],
    [sm.distinctLicenses, "distinct licenses"],
  ];
  $("#cards").innerHTML = cards.map(([n, l]) => `<div class="card"><div class="n">${esc(n)}</div><div class="l">${l}</div></div>`).join("");
}

function renderOverview() {
  // facts are [label, html]; plain values are escaped as they are added
  const h = R.host, s = R.subject, facts = [];
  const add = (k, v) => v && facts.push([k, esc(v)]);
  if (h) {
    add("Variant", h.variant); add("Release", h.os.prettyName); add("Kernel", h.kernel); add("Architecture", h.architecture);
    add("Ubuntu Pro", h.pro.attached ? `attached (${(h.pro.services || []).join(", ")})` : "not attached");
    if (h.model) add("Model", `${h.model.brandId}/${h.model.model}${h.model.serial ? " · serial " + h.model.serial : ""}`);
    add("Detected because", (h.signals || []).join("; "));
  } else {
    add("Kind", s.kind); add("Name", s.name); add("Version", s.version); add("Base", s.base); add("Architectures", (s.architectures || []).join(", "));
    for (const [k, d] of Object.entries(s.digests || {})) facts.push([k, `<code>${esc(d)}</code>`]);
  }
  const p = R.provenance;
  if (p && p.runUrl) facts.push(["Built by", `<a href="${esc(p.runUrl)}">${esc(p.repository)}@${esc((p.commit || "").slice(0, 12))}</a>`]);
  else if (p) add("Built by", p.ci);
  if (R.vulnerabilities) add("Vulnerability data", `built ${new Date(R.vulnerabilities.db.built).toLocaleDateString()}${R.vulnerabilities.esmConsidered ? ", Ubuntu Pro fixes considered" : ""}`);
  add("Tool", `${R.tool.name} ${R.tool.version}`);
  $("#facts").innerHTML = facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("");
  $("#notes").innerHTML = (R.notes || []).map((n) => `<li>${esc(n)}</li>`).join("") || "<li>None</li>";

  const snaps = R.snaps || [];
  $("#snaps-wrap").hidden = snaps.length === 0;
  $("#snaps").innerHTML = snaps.map((s) => `<tr><td><a href="#" data-snap="${esc(s.name)}">${esc(s.name)}</a></td><td>${esc(s.version)}</td><td>${esc(s.revision)}</td><td>${esc(s.type)}</td><td>${esc(s.base)}</td><td>${esc(s.channel)}</td><td class="num">${s.packages}</td><td>${pills(s.vulnerabilities)}</td></tr>`).join("");
  document.querySelectorAll("[data-snap]").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault(); $("#p-snap").value = a.dataset.snap; renderPackages();
    document.querySelector('[data-tab="packages"]').click();
  }));
}

// issues groups findings the way fixes are published: one vulnerability in
// one source package (and snap), listing the binary packages affected.
function issues() {
  const by = new Map();
  for (const f of R.vulnerabilities.findings) {
    const src = f.source || f.package;
    const k = [f.id, src, f.version, f.snap || ""].join("|");
    if (!by.has(k)) by.set(k, { ...f, package: src, packages: [] });
    const i = by.get(k);
    if (!i.packages.includes(f.package)) i.packages.push(f.package);
    i.inactiveKernel = i.inactiveKernel && f.inactiveKernel;
  }
  const rank = (s) => SEV.length - SEV.indexOf(s || "unknown");
  return [...by.values()].sort((a, b) => (b.knownExploited - a.knownExploited) || (rank(b.severity) - rank(a.severity)) ||
    ((b.fixState === "fixed") - (a.fixState === "fixed")) || ((b.risk || 0) - (a.risk || 0)));
}
let ISSUES = [];

function renderVulns() {
  if (!R.vulnerabilities) { $("#vulns").innerHTML = `<tr><td colspan="7">Vulnerabilities were not checked for this report.</td></tr>`; $("#v-count").textContent = ""; return; }
  $("#v-oldk-wrap").hidden = !R.summary.inactiveKernelFindings;
  const q = $("#v-q").value.toLowerCase(), s = $("#v-sev").value, fixed = $("#v-fixed").checked, kev = $("#v-kev").checked;
  const oldk = $("#v-oldk").checked && R.summary.inactiveKernelFindings;
  const rows = ISSUES.filter((f) =>
    (!s || (f.severity || "unknown") === s) && (!fixed || f.fixState === "fixed") && (!kev || f.knownExploited) && (!oldk || !f.inactiveKernel) &&
    (!q || [f.id, f.package, f.snap, ...f.packages, ...(f.related || [])].some((x) => (x || "").toLowerCase().includes(q))));
  $("#v-count").textContent = `${rows.length} of ${ISSUES.length}`;
  $("#vulns").innerHTML = rows.slice(0, LIMIT).map((f) => `<tr>
    <td>${sev(f.severity)}${f.knownExploited ? ' <span class="kev" title="CISA Known Exploited Vulnerability">KEV</span>' : ""}</td>
    <td>${f.url ? `<a href="${esc(f.url)}" rel="noreferrer" target="_blank">${esc(f.id)}</a>` : esc(f.id)}${f.related ? `<br><small>${esc(f.related.join(", "))}</small>` : ""}</td>
    <td>${esc(f.package)}${f.packages.length > 1 || f.packages[0] !== f.package ? `<br><small title="${esc(f.packages.join(", "))}">${f.packages.length} package${f.packages.length > 1 ? "s" : ""}: ${esc(f.packages.slice(0, 3).join(", "))}${f.packages.length > 3 ? "…" : ""}</small>` : ""}</td>
    <td>${esc(f.version)}</td><td>${esc(f.snap)}</td>
    <td>${f.fixState === "fixed" ? esc((f.fixVersions || []).join(", ")) : esc(f.fixState)}</td>
    <td class="num">${f.epss ? (f.epss * 100).toFixed(1) + "%" : ""}</td></tr>`).join("") +
    (rows.length > LIMIT ? `<tr><td colspan="7" class="more">Showing ${LIMIT}; refine the filter to see more.</td></tr>` : "");
}

function renderPackages() {
  const q = $("#p-q").value.toLowerCase(), t = $("#p-type").value, sn = $("#p-snap").value;
  const rows = R.packages.filter((p) => (!t || p.type === t) && (!sn || (sn === "-" ? !p.snap : p.snap === sn)) &&
    (!q || [p.name, p.version, p.purl].some((x) => (x || "").toLowerCase().includes(q))));
  $("#p-count").textContent = `${rows.length} of ${R.packages.length}`;
  $("#packages").innerHTML = rows.slice(0, LIMIT).map((p) => `<tr><td>${esc(p.name)}</td><td>${esc(p.version)}</td><td>${esc(p.type)}</td><td>${esc(p.snap)}</td><td>${esc((p.licenses || []).join(", "))}</td><td class="purl">${esc(p.purl)}</td></tr>`).join("") +
    (rows.length > LIMIT ? `<tr><td colspan="6" class="more">Showing ${LIMIT}; refine the filter to see more.</td></tr>` : "");
}

const CATS = ["permissive", "weak-copyleft", "copyleft", "network-copyleft", "public-domain", "unknown"];
function renderLicenses() {
  const l = R.licenses;
  if (!l) return;
  const unrec = l.unrecognisedLicenses ?? l.licenses.filter((e) => !e.spdx).length;
  $("#l-policy").textContent = (l.policy
    ? `Policy ${l.policy}: ${(l.violations || []).length} packages in violation. `
    : "No policy was evaluated (use --license-policy). ") +
    `${l.packagesWithoutLicense} packages declare no license; ${unrec} license names were not recognised` +
    (l.packagesWithUnidentifiedText ? `; ${l.packagesWithUnidentifiedText} packages include license text that could not be identified.` : ".");
  const bc = l.packagesByCategory || {};
  $("#l-cats").innerHTML = CATS.filter((c) => bc[c]).map((c) => `<div class="card"><div class="n">${bc[c]}</div><div class="l">packages · ${c}</div></div>`).join("");
  const q = $("#l-q").value.toLowerCase(), cat = $("#l-cat").value, showUnrec = $("#l-unrec").checked;
  const rows = l.licenses.filter((e) => (showUnrec || e.spdx) && (!cat || (e.category || "unknown") === cat) &&
    (!q || [e.license, ...(e.aliases || []), ...(e.examples || [])].some((x) => (x || "").toLowerCase().includes(q))));
  $("#l-count").textContent = `${rows.length} of ${l.licenses.length}`;
  $("#licenses").innerHTML = rows.slice(0, LIMIT).map((e) => `<tr><td>${e.spdx ? esc(e.license) : `<i>${esc(e.license)}</i>`}</td><td>${esc(e.category || (e.spdx ? "" : "unknown"))}</td><td class="num">${e.packages}</td><td><small>${esc((e.aliases || []).slice(0, 6).join(", "))}${(e.aliases || []).length > 6 ? "…" : ""}</small></td><td>${esc((e.examples || []).join(", "))}</td></tr>`).join("");
}

function renderFiles() {
  const id = encodeURIComponent(current);
  const files = [{ path: "report.json", format: "report" }, ...R.files];
  $("#files").innerHTML = files.map((f) => `<li><a href="api/reports/${id}/files/${encodeURIComponent(f.path)}">${esc(f.path)}</a> <small>${esc(f.format)}${f.sha256 ? " · sha256 " + esc(f.sha256.slice(0, 16)) + "…" : ""}</small></li>`).join("");
}

function fillFilters() {
  const types = [...new Set(R.packages.map((p) => p.type))].sort();
  $("#p-type").innerHTML = `<option value="">All types</option>` + types.map((t) => `<option>${esc(t)}</option>`).join("");
  const snaps = (R.snaps || []).map((s) => s.name);
  $("#p-snap").innerHTML = `<option value="">Anywhere</option>` + (snaps.length ? `<option value="-">Outside snaps</option>` : "") + snaps.map((s) => `<option>${esc(s)}</option>`).join("");
}

function render() {
  $("#main").hidden = false;
  ISSUES = R.vulnerabilities ? issues() : [];
  renderHeader(); renderCards(); renderOverview(); fillFilters(); renderVulns(); renderPackages(); renderLicenses(); renderFiles();
}

["#v-q", "#v-sev", "#v-fixed", "#v-kev", "#v-oldk"].forEach((s) => $(s).addEventListener("input", renderVulns));
["#p-q", "#p-type", "#p-snap"].forEach((s) => $(s).addEventListener("input", renderPackages));
["#l-q", "#l-cat", "#l-unrec"].forEach((s) => $(s).addEventListener("input", renderLicenses));

// ---- data -----------------------------------------------------------------
async function loadHistory() {
  const list = await getJSON("api/reports");
  $("#history").innerHTML = list.map((r, i) => `<option value="${esc(r.id)}">${i === 0 ? "Latest · " : ""}${new Date(r.generatedAt).toLocaleString()}</option>`).join("");
  $("#history").hidden = list.length < 2;
  return list;
}
async function load(id) {
  current = id;
  R = await getJSON(`api/reports/${encodeURIComponent(id)}`);
  render();
}
$("#history").addEventListener("change", (e) => load(e.target.value));

let wasScanning = false;
async function poll() {
  try {
    const st = await getJSON("api/state");
    $("#rescan").hidden = !st.canScan;
    $("#rescan").disabled = st.scanning;
    $("#rescan").textContent = st.scanning ? "Scanning…" : "Scan now";
    if (st.scanning) banner(`Scanning since ${new Date(st.startedAt).toLocaleTimeString()}. Large systems take a few minutes.`);
    else if (st.lastError) banner(`Last scan failed: ${st.lastError}`, true);
    else banner("");
    if (wasScanning && !st.scanning) { const l = await loadHistory(); if (l.length) await load(l[0].id); }
    wasScanning = st.scanning;
    setTimeout(poll, st.scanning ? 2000 : 15000);
  } catch (e) { banner(`Lost contact with ubuntu-sbom: ${e.message}`, true); setTimeout(poll, 5000); }
}
$("#rescan").addEventListener("click", async () => {
  const r = await fetch("api/scan", { method: "POST", headers: { "X-Ubuntu-SBOM": "1" } });
  if (!r.ok) banner(await r.text(), true);
  poll();
});

(async () => {
  const list = await loadHistory().catch(() => []);
  if (list.length) await load(list[0].id);
  else $("#subject").textContent = "No reports yet";
  poll();
})();
