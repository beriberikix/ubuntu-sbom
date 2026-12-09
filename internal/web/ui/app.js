"use strict";
const $ = (s) => document.querySelector(s);
const SEV = ["critical", "high", "medium", "low", "negligible", "unknown"];
const LIMIT = 500;
let R = null; // current report
let current = "latest";

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function sev(s) { s = SEV.includes(s) ? s : "unknown"; return `<span class="p-status-label--${s}">${s}</span>`; }
function pills(counts) {
  if (!counts) return "";
  return `<span class="sbom-severities">${SEV.filter((s) => counts[s]).map((s) => `<span class="p-status-label--${s}" title="${s}">${counts[s]}</span>`).join("")}</span>`;
}
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}
function banner(msg, err) {
  $("#banner").hidden = !msg;
  $("#banner-msg").textContent = msg || "";
  $("#banner-box").className = err ? "p-notification--negative" : "p-notification--information";
}

// Vanilla themes: follow the system's light or dark preference.
const dark = window.matchMedia("(prefers-color-scheme: dark)");
function theme() { document.body.classList.toggle("is-dark", dark.matches); document.body.classList.toggle("is-paper", !dark.matches); }
dark.addEventListener("change", theme); theme();

// ---- tabs -----------------------------------------------------------------
// Vanilla tabs (https://vanillaframework.io/docs/patterns/tabs), with the
// ARIA tabs keyboard model: arrow keys move between tabs.
const TABS = [...document.querySelectorAll('[role="tab"]')];
function selectTab(tab, focus) {
  for (const t of TABS) {
    const on = t === tab;
    t.setAttribute("aria-selected", on);
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
  }
  if (focus) tab.focus();
}
TABS.forEach((t, i) => {
  t.addEventListener("click", () => selectTab(t));
  t.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (step) { e.preventDefault(); selectTab(TABS[(i + step + TABS.length) % TABS.length], true); }
    if (e.key === "Home") { e.preventDefault(); selectTab(TABS[0], true); }
    if (e.key === "End") { e.preventDefault(); selectTab(TABS[TABS.length - 1], true); }
  });
});

// ---- rendering --------------------------------------------------------------
function renderHeader() {
  const h = R.host;
  const s = R.subject;
  $("#subject").textContent = h ? `${s.name} · ${h.os.prettyName} · ${h.variant}` : `${s.kind} ${s.name} ${s.version || ""}`;
  $("#scanned").textContent = `Scanned ${new Date(R.generatedAt).toLocaleString()}`;
}

function renderCards() {
  const sm = R.summary, v = sm.vulnerabilities;
  const total = v ? Object.values(v).reduce((a, b) => a + b, 0) : null;
  const fixBy = sm.fixableBy ? [["os", R.host ? "apt upgrade" : "Ubuntu packages"], ["snaps", "inside snaps"], ["other", "other software"]]
    .filter(([k]) => sm.fixableBy[k]).map(([k, l]) => `${sm.fixableBy[k]} ${l}`).join(" · ") : "";
  const installed = installedLabel();
  const cards = [
    sm.installedDebs
      ? [sm.installedDebs, installed.long, `<span class="p-text--small">${esc(sm.packages)} packages in all${sm.snaps ? `, including ${esc(sm.snapDebs || 0)} Ubuntu packages inside ${esc(sm.snaps)} snaps` : ""}</span>`]
      : [sm.packages, sm.snaps ? `packages, in ${sm.snaps} snaps and the system` : "packages", ""],
    [total ?? "–", total === null ? "vulnerabilities not checked" : "distinct vulnerabilities", pills(v)],
    [total === null ? "–" : (sm.fixable || 0), "have a fix", fixBy ? `<span class="p-text--small">${esc(fixBy)}</span>` : ""],
    [sm.distinctLicenses, "licenses", ""],
  ];
  $("#cards").innerHTML = cards.map(([n, l, extra]) => `<div class="col-3 col-medium-3 p-card">
    <p class="sbom-stat u-text--figures">${esc(n)}</p><p class="u-text--muted u-no-margin--bottom">${esc(l)}</p>${extra ? `<div>${extra}</div>` : ""}</div>`).join("");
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
    const from = { option: "set with --release", version: "from its version", base: "from its base", contents: "from its contents", "build-environment": "assumed from the build machine" };
    add("Ubuntu release", s.release ? `${s.release} (${from[s.releaseFrom] || s.releaseFrom})` : "unknown");
    for (const [k, d] of Object.entries(s.digests || {})) facts.push([k, `<code>${esc(d)}</code>`]);
  }
  const p = R.provenance;
  if (p && p.runUrl) facts.push(["Built by", `<a href="${esc(p.runUrl)}">${esc(p.repository)}@${esc((p.commit || "").slice(0, 12))}</a>`]);
  else if (p) add("Built by", p.ci);
  if (R.vulnerabilities) add("Vulnerability data", `built ${new Date(R.vulnerabilities.db.built).toLocaleDateString()}${R.vulnerabilities.esmConsidered ? ", Ubuntu Pro fixes considered" : ""}`);
  add("Tool", `${R.tool.name} ${R.tool.version}`);
  $("#facts").innerHTML = facts.map(([k, v]) => `<tr><th scope="row">${esc(k)}</th><td>${v}</td></tr>`).join("");
  $("#notes").innerHTML = (R.notes || []).map((n) => `<li class="p-list__item">${esc(n)}</li>`).join("") || `<li class="p-list__item u-text--muted">None</li>`;

  const sm = R.summary, inst = R.packages.filter(isInstalledDeb).length, inSnaps = R.packages.filter(VIEWS.snapdebs).length;
  $("#debs-wrap").hidden = !inst && !inSnaps;
  $("#debs-summary").innerHTML = [
    inst ? `<li class="p-list__item"><a href="#" data-view="installed">${inst} ${esc(installedLabel().long)}</a>${R.host ? ` <span class="u-text--muted">— the same list as <code>apt list --installed</code></span>` : ""}</li>` : "",
    inSnaps ? `<li class="p-list__item"><a href="#" data-view="snapdebs">${inSnaps} Ubuntu packages inside ${sm.snaps || ""} snaps</a> <span class="u-text--muted">— staged into the snaps by their publishers; updated when the snap is</span></li>` : "",
  ].join("");
  document.querySelectorAll("[data-view]").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault(); $("#p-view").value = a.dataset.view; $("#p-type").value = ""; $("#p-snap").value = ""; renderPackages();
    selectTab($("#tab-packages"));
  }));

  const snaps = R.snaps || [];
  $("#snaps-wrap").hidden = snaps.length === 0;
  $("#snaps").innerHTML = snaps.map((s) => `<tr><td><a href="#" data-snap="${esc(s.name)}">${esc(s.name)}</a></td><td>${esc(s.version)}</td><td class="u-align--right">${esc(s.revision)}</td><td>${esc(s.type)}</td><td>${esc(s.base)}</td><td>${esc(s.channel)}</td><td class="u-align--right">${s.packages}</td><td>${pills(s.vulnerabilities)}</td></tr>`).join("");
  document.querySelectorAll("[data-snap]").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault(); $("#p-view").value = ""; $("#p-snap").value = a.dataset.snap; renderPackages();
    selectTab($("#tab-packages"));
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
    <td>${sev(f.severity)}${f.knownExploited ? ' <span class="sbom-kev" title="CISA Known Exploited Vulnerability">KEV</span>' : ""}</td>
    <td>${f.url ? `<a href="${esc(f.url)}" rel="noreferrer" target="_blank">${esc(f.id)}</a>` : esc(f.id)}${f.related ? `<br><small>${esc(f.related.join(", "))}</small>` : ""}</td>
    <td>${esc(f.package)}${f.packages.length > 1 || f.packages[0] !== f.package ? `<br><small title="${esc(f.packages.join(", "))}">${f.packages.length} package${f.packages.length > 1 ? "s" : ""}: ${esc(f.packages.slice(0, 3).join(", "))}${f.packages.length > 3 ? "…" : ""}</small>` : ""}</td>
    <td>${esc(f.version)}</td><td>${esc(f.snap)}</td>
    <td>${f.fixState === "fixed" ? esc((f.fixVersions || []).join(", ")) : esc(f.fixState)}</td>
    <td class="u-align--right">${f.epss ? (f.epss * 100).toFixed(1) + "%" : ""}</td></tr>`).join("") +
    (rows.length > LIMIT ? `<tr><td colspan="7" class="u-text--muted">Showing ${LIMIT}; refine the filter to see more.</td></tr>` : "");
}

// "Installed" debs are the ones in the system's (or image's) own dpkg
// database: what `apt list --installed` shows.
function isInstalledDeb(p) { return p.type === "deb" && !p.snap && (p.foundBy ? p.foundBy === "dpkg-db-cataloger" : true); }
function installedLabel() {
  return R.host
    ? { short: "Ubuntu packages (apt)", long: "Ubuntu packages installed with apt" }
    : { short: "Ubuntu packages", long: "Ubuntu packages installed in it" };
}
const VIEWS = { installed: isInstalledDeb, snapdebs: (p) => p.type === "deb" && !!p.snap };

function renderPackages() {
  const q = $("#p-q").value.toLowerCase(), t = $("#p-type").value, sn = $("#p-snap").value, view = VIEWS[$("#p-view").value];
  const rows = R.packages.filter((p) => (!view || view(p)) && (!t || p.type === t) && (!sn || (sn === "-" ? !p.snap : p.snap === sn)) &&
    (!q || [p.name, p.version, p.purl, p.source].some((x) => (x || "").toLowerCase().includes(q))));
  $("#p-count").textContent = `${rows.length} of ${R.packages.length}`;
  $("#packages").innerHTML = rows.slice(0, LIMIT).map((p) => `<tr><td>${esc(p.name)}</td><td>${esc(p.version)}</td><td>${esc(p.type)}</td><td>${p.source && p.source !== p.name ? esc(p.source) : ""}</td><td>${esc(p.snap)}</td><td>${esc((p.licenses || []).join(", "))}</td><td class="sbom-purl">${esc(p.purl)}</td></tr>`).join("") +
    (rows.length > LIMIT ? `<tr><td colspan="7" class="u-text--muted">Showing ${LIMIT}; refine the filter to see more.</td></tr>` : "");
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
  $("#l-cats").innerHTML = CATS.filter((c) => bc[c]).map((c) => `<div class="col-2 col-medium-2 p-card"><p class="sbom-stat u-text--figures">${bc[c]}</p><p class="u-text--muted u-no-margin--bottom">${c}</p></div>`).join("");
  const q = $("#l-q").value.toLowerCase(), cat = $("#l-cat").value, showUnrec = $("#l-unrec").checked;
  const rows = l.licenses.filter((e) => (showUnrec || e.spdx) && (!cat || (e.category || "unknown") === cat) &&
    (!q || [e.license, ...(e.aliases || []), ...(e.examples || [])].some((x) => (x || "").toLowerCase().includes(q))));
  $("#l-count").textContent = `${rows.length} of ${l.licenses.length}`;
  $("#licenses").innerHTML = rows.slice(0, LIMIT).map((e) => `<tr><td>${e.spdx ? esc(e.license) : `<i>${esc(e.license)}</i>`}</td><td>${esc(e.category || (e.spdx ? "" : "unknown"))}</td><td class="u-align--right">${e.packages}</td><td><small>${esc((e.aliases || []).slice(0, 6).join(", "))}${(e.aliases || []).length > 6 ? "…" : ""}</small></td><td>${esc((e.examples || []).join(", "))}</td></tr>`).join("");
}

function renderFiles() {
  const id = encodeURIComponent(current);
  const files = [{ path: "report.json", format: "report" }, ...R.files];
  $("#files").innerHTML = files.map((f) => `<li class="p-list__item"><a href="api/reports/${id}/files/${encodeURIComponent(f.path)}">${esc(f.path)}</a> <br><span class="p-text--small u-text--muted">${esc(f.format)}${f.sha256 ? " · sha256 " + esc(f.sha256.slice(0, 16)) + "…" : ""}</span></li>`).join("");
}

function fillFilters() {
  const types = [...new Set(R.packages.map((p) => p.type))].sort();
  $("#p-type").innerHTML = `<option value="">All types</option>` + types.map((t) => `<option>${esc(t)}</option>`).join("");
  // Start on the installed Ubuntu packages when there are any.
  $("#p-view").options[0].textContent = installedLabel().short;
  $("#p-view").value = R.packages.some(isInstalledDeb) ? "installed" : "";
  const snaps = (R.snaps || []).map((s) => s.name);
  $("#p-snap").innerHTML = `<option value="">Anywhere</option>` + (snaps.length ? `<option value="-">Outside snaps</option>` : "") + snaps.map((s) => `<option>${esc(s)}</option>`).join("");
}

function render() {
  $("#main").hidden = false;
  ISSUES = R.vulnerabilities ? issues() : [];
  renderHeader(); renderCards(); renderOverview(); fillFilters(); renderVulns(); renderPackages(); renderLicenses(); renderFiles();
}

["#v-q", "#v-sev", "#v-fixed", "#v-kev", "#v-oldk"].forEach((s) => $(s).addEventListener("input", renderVulns));
["#p-q", "#p-view", "#p-type", "#p-snap"].forEach((s) => $(s).addEventListener("input", renderPackages));
["#l-q", "#l-cat", "#l-unrec"].forEach((s) => $(s).addEventListener("input", renderLicenses));
// Search boxes filter as you type; submitting does nothing, clearing re-renders.
document.querySelectorAll("form[data-filter]").forEach((f) => {
  f.addEventListener("submit", (e) => e.preventDefault());
  f.addEventListener("reset", () => setTimeout(() => f.querySelector("input").dispatchEvent(new Event("input"))));
});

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
  else { $("#subject").textContent = "No reports yet"; $("#scanned").textContent = "Run a scan to see what is installed."; }
  poll();
})();
