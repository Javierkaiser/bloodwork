// Smoke-test the WebAssembly module outside the browser.
// Usage: node scripts/test-wasm.mjs [path/to/app.wasm]
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const wasmPath = process.argv[2] || path.join(root, "dist", "app.wasm");
const mod = await WebAssembly.compile(fs.readFileSync(wasmPath));
const ex = (await WebAssembly.instantiate(mod, {})).exports;
if (ex.__wasm_call_ctors) ex.__wasm_call_ctors();

const enc = new TextEncoder();
const dec = new TextDecoder();
const OUT = 8 << 20;
const STATE = 16 << 20;
const alloc = (bytes) => {
  const p = ex.blood_alloc(Math.max(bytes.length, 1), 16) >>> 0;
  new Uint8Array(ex.memory.buffer).set(bytes, p);
  return p;
};
const free = (p, len) => ex.blood_free(p, len + 1);
const outPtr = ex.blood_alloc(OUT, 16) >>> 0;
const statePtr = BigInt(ex.blood_alloc(STATE, 16) >>> 0);
const handle = ex.bw_open(statePtr, BigInt(STATE), BigInt(Date.now()));
if (!handle) throw new Error("bw_open failed");

function action(act, arg = "", input = "") {
  const a = enc.encode(act), g = enc.encode(arg), i = enc.encode(input);
  const ap = alloc(a), gp = alloc(g), ip = alloc(i);
  const n = ex.bw_action(handle, ap, a.length, gp, g.length, ip, i.length, outPtr, OUT);
  free(ap, a.length); free(gp, g.length); free(ip, i.length);
  if (n < 0) throw new Error(`${act} returned ${n}`);
  return n > 0 ? dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n)) : "";
}

let failed = 0;
const n0 = ex.bw_html(handle, outPtr, OUT);
const initial = n0 > 0 ? dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n0)) : "";
if (initial.includes('class="panel"') && initial.includes('<section id="results"')) {
  console.log(`shell     ok  ${initial.length} B  (tabs + panel + empty results)`);
} else {
  failed++;
  console.error("shell FAILED: missing panel/results in bw_html output");
}

for (const tool of ["access", "fail2ban", "certs", "csv"]) {
  try {
    action("tool", tool);
    const t0 = performance.now();
    const html = action("sample");
    const ms = performance.now() - t0;
    if (!html.includes('<section id="results" class="results">')) throw new Error("no #results in markup");
    if (!html.includes('data-act="export"')) throw new Error("no export row");
    const n = ex.bw_export(handle, outPtr, OUT);
    if (n <= 0) throw new Error("empty export");
    const json = JSON.parse(dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n)));
    console.log(`${tool.padEnd(9)} ${ms.toFixed(1).padStart(6)} ms  html ${html.length} B  json keys: ${Object.keys(json).slice(0, 4).join(", ")}…`);
  } catch (e) {
    failed++;
    console.error(`${tool} FAILED: ${e.message}`);
  }
}

// The original analyze_* exports keep their contract: raw bytes in, JSON out.
try {
  const line = '1.2.3.4 - - [22/Dec/2026:05:40:10 +0000] "GET /a HTTP/2.0" 200 10 "-" "ua"\n';
  const bytes = enc.encode(line);
  const ip = alloc(bytes);
  const n = ex.analyze_access(ip, bytes.length, outPtr, OUT);
  free(ip, bytes.length);
  if (n < 0) throw new Error(`analyze_access returned ${n}`);
  const out = JSON.parse(dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n)));
  if (out.lines !== 1) throw new Error(`lines=${out.lines}`);
  console.log(`analyze_access ok  ${JSON.stringify(out).slice(0, 120)}…`);
} catch (e) {
  failed++;
  console.error(`analyze_access FAILED: ${e.message}`);
}
process.exit(failed ? 1 : 0);
