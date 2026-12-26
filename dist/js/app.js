// Bloodwork front-end — calls the WebAssembly module compiled from Blood.
import { getSample } from "./samples.js";

const WASM_URL = "app.wasm";
const OUT_CAP = 8 * 1024 * 1024;
const FN = { access: "analyze_access", fail2ban: "analyze_fail2ban", certs: "analyze_certs", csv: "analyze_csv" };

const TOOLS = {
  access: {
    title: "Access log",
    sub: "Apache / Nginx combined format — traffic, statuses, top talkers and a per-minute timeline.",
    dropTitle: "Drop your access log here",
    dropHint: "or click to browse · .log .txt — large files welcome",
    exportName: "bloodwork-access.json",
  },
  fail2ban: {
    title: "Fail2ban",
    sub: "fail2ban.log — bans, unbans and findings per jail, plus the most persistent offenders.",
    dropTitle: "Drop your fail2ban.log here",
    dropHint: "or click to browse · /var/log/fail2ban.log",
    exportName: "bloodwork-fail2ban.json",
  },
  certs: {
    title: "Certificates",
    sub: "Paste or drop PEM certificates — subject, issuer, validity window and days remaining.",
    dropTitle: "Drop PEM certificates here",
    dropHint: "or click to browse · fullchain.pem / cert.pem",
    exportName: "bloodwork-certs.json",
  },
  csv: {
    title: "CSV",
    sub: "Delimiter sniffing, column typing and quick statistics for any CSV or TSV file.",
    dropTitle: "Drop a CSV file here",
    dropHint: "or click to browse · .csv .tsv — comma, semicolon or tab",
    exportName: "bloodwork-csv.json",
  },
};

const $ = (sel) => document.querySelector(sel);
const nf = new Intl.NumberFormat("en-US");
const n = (x) => nf.format(x ?? 0);
const pct = (a, b) => (b > 0 ? ((a / b) * 100).toFixed(1) + "%" : "0%");

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function fmtBytes(b) {
  if (b < 1024) return `${n(b)} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} kB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(2)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}
function fmtDate(epoch) {
  const d = new Date(epoch * 1000);
  return d.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });
}

/* ---------------- WASM ---------------- */
let ex = null;
let ready = null;

function initWasm() {
  if (ready) return ready;
  ready = (async () => {
    const r = await fetch(WASM_URL);
    if (!r.ok) throw new Error(`Could not load ${WASM_URL} (${r.status})`);
    const buf = await r.arrayBuffer();
    let inst;
    try {
      inst = await WebAssembly.instantiate(buf, {});
    } catch (e) {
      throw new Error("Invalid WebAssembly module: " + e.message);
    }
    ex = inst.instance.exports;
    if (ex.__wasm_call_ctors) ex.__wasm_call_ctors();
    return ex;
  })();
  return ready;
}

function run(tool, text) {
  const bytes = new TextEncoder().encode(text);
  const inPtr = ex.blood_alloc(Math.max(bytes.length, 1), 16) >>> 0;
  const outPtr = ex.blood_alloc(OUT_CAP, 16) >>> 0;
  if (!inPtr || !outPtr) throw new Error("Out of memory in the module");
  const mem = new Uint8Array(ex.memory.buffer);
  mem.set(bytes, inPtr);
  const len = ex[FN[tool]](inPtr, bytes.length, outPtr, OUT_CAP);
  if (len < 0) {
    ex.blood_free(inPtr, bytes.length + 1);
    ex.blood_free(outPtr, OUT_CAP);
    if (len === -2) throw new Error("Input is not valid UTF-8");
    if (len === -1) throw new Error("Output exceeds the buffer");
    throw new Error("Error " + len);
  }
  const raw = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, outPtr, len));
  ex.blood_free(inPtr, bytes.length + 1);
  ex.blood_free(outPtr, OUT_CAP);
  return JSON.parse(raw);
}

/* ---------------- UI state ---------------- */
let tool = "access";
let lastResult = null;

const els = {
  tabs: $("#tabs"),
  title: $("#tool-title"),
  sub: $("#tool-sub"),
  drop: $("#drop"),
  dropTitle: $("#drop-title"),
  dropHint: $("#drop-hint"),
  file: $("#file"),
  status: $("#status-line"),
  results: $("#results"),
  pasteBox: $("#paste-box"),
  pasteInput: $("#paste-input"),
};

function setStatus(msg, err = false) {
  els.status.textContent = msg;
  els.status.classList.toggle("err", err);
}

function setTool(next) {
  tool = next;
  document.querySelectorAll(".tab").forEach((b) => {
    const on = b.dataset.tab === tool;
    b.classList.toggle("is-active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  const t = TOOLS[tool];
  els.title.textContent = t.title;
  els.sub.textContent = t.sub;
  els.dropTitle.textContent = t.dropTitle;
  els.dropHint.textContent = t.dropHint;
  els.results.hidden = true;
  els.results.innerHTML = "";
  lastResult = null;
  setStatus("Waiting for a file.");
}

async function analyzeText(text, sourceLabel) {
  if (!text || !text.trim()) {
    setStatus("The file is empty.", true);
    return;
  }
  try {
    await initWasm();
    const t0 = performance.now();
    const res = run(tool, text);
    const ms = performance.now() - t0;
    lastResult = res;
    const lines = text.split("\n").filter((l) => l.trim().length > 0).length;
    setStatus(`${n(lines)} lines · ${(text.length / 1024).toFixed(1)} kB · analyzed in ${ms.toFixed(1)} ms${sourceLabel ? " · " + sourceLabel : ""}`);
    render(tool, res);
  } catch (e) {
    setStatus(String(e.message || e), true);
    els.results.hidden = true;
  }
}

async function handleFile(file) {
  if (!file) return;
  try {
    const text = await file.text();
    await analyzeText(text, file.name);
  } catch (e) {
    setStatus("Could not read the file: " + e.message, true);
  }
}

/* ---------------- render helpers ---------------- */
function cards(items) {
  return `<div class="cards">${items
    .map((c) => `<div class="card"><div class="k">${esc(c.k)}</div><div class="v">${c.v}</div>${c.s ? `<div class="s">${esc(c.s)}</div>` : ""}</div>`)
    .join("")}</div>`;
}

function rankList(pairs, total, limit = 10) {
  if (!pairs || !pairs.length) return `<div class="hint">Sin datos</div>`;
  const max = pairs[0][1] || 1;
  return `<div class="rank">${pairs
    .slice(0, limit)
    .map(([label, count]) => `<div class="rank-row"><span class="fill" style="width:${(count / max) * 100}%"></span><span class="label" title="${esc(label)}">${esc(label)}</span><span class="n">${n(count)}<small>${pct(count, total)}</small></span></div>`)
    .join("")}</div>`;
}

function timeline(buckets) {
  if (!buckets || !buckets.length) return "";
  const max = Math.max(...buckets.map((b) => b[1]), 1);
  const bars = buckets
    .map(([t, c]) => `<span class="bar" style="height:${Math.max(3, (c / max) * 100)}%" title="${esc(t)} · ${n(c)} req"></span>`)
    .join("");
  const first = buckets[0][0], last = buckets[buckets.length - 1][0];
  const peak = buckets.reduce((a, b) => (b[1] > a[1] ? b : a));
  return `<div class="block"><h3>Requests per minute <span>${esc(first.replace("T", " "))} → ${esc(last.replace("T", " "))} · peak ${n(peak[1])} at ${esc(peak[0].slice(11))}</span></h3><div class="timeline">${bars}</div></div>`;
}

function resultsShell(inner, exportName) {
  return `${inner}<div class="export-row" style="justify-content:flex-end"><button class="btn ghost" id="btn-export">Download JSON</button><span class="hint" style="margin:0">${esc(exportName)}</span></div>`;
}

/* ---------------- renderers ---------------- */
function render(t, d) {
  let html = "";
  if (t === "access") html = renderAccess(d);
  else if (t === "fail2ban") html = renderFail2ban(d);
  else if (t === "certs") html = renderCerts(d);
  else if (t === "csv") html = renderCsv(d);
  els.results.innerHTML = resultsShell(html, TOOLS[t].exportName);
  els.results.hidden = false;
  const exp = $("#btn-export");
  if (exp) exp.onclick = () => download();
  els.results.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function renderAccess(d) {
  const total = d.parsed || 1;
  const c4 = d.classes["4xx"] || 0, c5 = d.classes["5xx"] || 0;
  const topIp = d.ips[0], topPath = d.paths[0];
  const cardsHtml = cards([
    { k: "Lines", v: n(d.lines), s: `${n(d.parsed)} parsed · ${n(d.skipped)} skipped` },
    { k: "Bandwidth", v: fmtBytes(d.bytes), s: `${n(d.bytes)} bytes` },
    { k: "4xx responses", v: n(c4), s: pct(c4, total) + " of requests" },
    { k: "5xx responses", v: n(c5), s: pct(c5, total) + " of requests" },
    { k: "Top client", v: topIp ? n(topIp[1]) : "0", s: topIp ? topIp[0] : "—" },
    { k: "Top path", v: topPath ? n(topPath[1]) : "0", s: topPath ? topPath[0] : "—" },
  ]);
  const two = `<div class="grid2">
    <div class="block"><h3>Top clients <span>requests</span></h3>${rankList(d.ips, total)}</div>
    <div class="block"><h3>Top paths <span>requests</span></h3>${rankList(d.paths, total)}</div>
  </div>`;
  const three = `<div class="grid2">
    <div class="block"><h3>Not found (404) <span>paths</span></h3>${rankList(d.notfound, d.notfound.reduce((a, b) => a + b[1], 0) || 1)}</div>
    <div class="block"><h3>Status codes <span>responses</span></h3>${rankList(d.statuses, total)}</div>
  </div>`;
  const grid = `<div class="grid2">
    <div class="block"><h3>Methods</h3>${rankList(d.methods, total, 8)}</div>
    <div class="block"><h3>Top user agents</h3>${rankList(d.uas, total, 8)}</div>
  </div>`;
  return cardsHtml + timeline(d.timeline) + two + three + grid;
}

function renderFail2ban(d) {
  const total = d.bans || 1;
  const cardsHtml = cards([
    { k: "Events", v: n(d.events), s: `${n(d.lines)} log lines` },
    { k: "Found", v: n(d.found) },
    { k: "Bans", v: n(d.bans) },
    { k: "Unbans", v: n(d.unbans) },
    { k: "Still banned", v: n(d.active), s: "open bans at end of log" },
  ]);
  const rows = d.jails.length
    ? `<table class="tbl"><thead><tr><th>Jail</th><th class="num">Found</th><th class="num">Bans</th><th class="num">Unbans</th></tr></thead><tbody>${d.jails
        .map((j) => `<tr><td class="mono">${esc(j.name)}</td><td class="num">${n(j.found)}</td><td class="num">${n(j.bans)}</td><td class="num">${n(j.unbans)}</td></tr>`)
        .join("")}</tbody></table>`
    : `<div class="hint">Sin jails en este log</div>`;
  return cardsHtml + `<div class="grid2"><div class="block"><h3>Per jail</h3>${rows}</div><div class="block"><h3>Most banned IPs <span>bans</span></h3>${rankList(d.ips, total, 10)}</div></div>`;
}

function renderCerts(d) {
  const now = Date.now() / 1000;
  if (!d.certs.length) {
    return `<div class="block"><h3>No certificates found</h3><p class="hint">No valid <code>-----BEGIN CERTIFICATE-----</code> block was found in the input (${n(d.errors)} invalid blocks).</p></div>`;
  }
  const sorted = [...d.certs].sort((a, b) => (a.notAfter || 0) - (b.notAfter || 0));
  const exp = sorted.filter((c) => c.notAfter < now).length;
  const warn = sorted.filter((c) => c.notAfter >= now && c.notAfter - now < 30 * 86400).length;
  const cardsHtml = cards([
    { k: "Certificates", v: n(d.count), s: d.errors ? `${d.errors} invalid blocks ignored` : "PEM blocks parsed" },
    { k: "Expired", v: n(exp) },
    { k: "Expiring < 30d", v: n(warn) },
    { k: "Next expiry", v: sorted[0] ? fmtDate(sorted[0].notAfter) : "—", s: sorted[0] ? sorted[0].cn || "—" : "" },
  ]);
  const grid = `<div class="cert-grid">${sorted
    .map((c) => {
      const days = Math.floor((c.notAfter - now) / 86400);
      const state = days < 0 ? "bad" : days < 30 ? "warn" : "ok";
      const label = days < 0 ? `expired ${-days}d ago` : `${days} days left`;
      return `<div class="cert">
        <div class="cn">${esc(c.cn || "(no CN)")}</div>
        <div class="issuer">issued by ${esc(c.issuer || "unknown")}</div>
        <div class="dates"><span>from ${fmtDate(c.notBefore)}</span><span>to ${fmtDate(c.notAfter)}</span></div>
        <div class="cert-foot"><span class="badge ${state}">${label}</span><span class="days">${days < 0 ? "✕" : days}</span></div>
      </div>`;
    })
    .join("")}</div>`;
  return cardsHtml + `<div class="block"><h3>Certificates <span>soonest expiry first</span></h3>${grid}</div>`;
}

function renderCsv(d) {
  const cardsHtml = cards([
    { k: "Rows", v: n(d.rows) },
    { k: "Columns", v: n(d.cols) },
    { k: "Delimiter", v: d.delimiter === "\t" ? "TAB" : d.delimiter === ";" ? ";" : ",", s: d.delimiter === "\t" ? "tab-separated" : "detected" },
    { k: "Numeric cols", v: n(d.columns.filter((c) => c.type === "number").length) },
  ]);
  const cols = d.columns
    .map((c) => {
      const badge = c.type === "number" ? "ok" : c.type === "empty" ? "dim" : "warn";
      let meta = `<span>${n(c.nonEmpty)} values · ${n(c.empty)} empty · ${n(c.unique)} unique</span>`;
      if (c.type === "number") meta += `<span>min ${c.min} · max ${c.max}</span><span>avg ${c.avg}</span>`;
      if (c.type === "text" && c.top) meta += `<span>top: ${c.top.map(([v, k]) => `${esc(v)} (${k})`).slice(0, 3).join(", ")}</span>`;
      return `<div class="col"><div class="name"><span>${esc(c.name)}</span><span class="badge ${badge}">${c.type}</span></div><div class="meta">${meta}</div></div>`;
    })
    .join("");
  return cardsHtml + `<div class="block"><h3>Columns <span>inferred types & statistics</span></h3><div class="col-grid">${cols}</div></div>`;
}

function download() {
  if (!lastResult) return;
  const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = TOOLS[tool].exportName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

/* ---------------- wiring ---------------- */
function wire() {
  els.tabs.addEventListener("click", (e) => {
    const b = e.target.closest(".tab");
    if (b && b.dataset.tab && b.dataset.tab !== tool) setTool(b.dataset.tab);
  });
  els.drop.addEventListener("click", () => els.file.click());
  els.drop.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      els.file.click();
    }
  });
  els.file.addEventListener("change", () => {
    handleFile(els.file.files[0]);
    els.file.value = "";
  });
  ["dragenter", "dragover"].forEach((ev) => els.drop.addEventListener(ev, (e) => { e.preventDefault(); els.drop.classList.add("is-over"); }));
  ["dragleave", "drop"].forEach((ev) => els.drop.addEventListener(ev, (e) => { e.preventDefault(); els.drop.classList.remove("is-over"); }));
  els.drop.addEventListener("drop", (e) => {
    const f = e.dataTransfer?.files?.[0];
    if (f) handleFile(f);
  });
  $("#btn-sample").addEventListener("click", async () => {
    await analyzeText(getSample(tool), "sample data");
  });
  $("#btn-paste").addEventListener("click", () => {
    els.pasteBox.hidden = !els.pasteBox.hidden;
    if (!els.pasteBox.hidden) els.pasteInput.focus();
  });
  $("#btn-hide-paste").addEventListener("click", () => { els.pasteBox.hidden = true; });
  $("#btn-run-paste").addEventListener("click", async () => {
    await analyzeText(els.pasteInput.value, "pasted text");
  });
  // warm the module up so the first drop is instant
  initWasm().catch((e) => setStatus(String(e.message || e), true));
}

setTool("access");
wire();
