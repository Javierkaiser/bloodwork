// Smoke-test the WebAssembly module outside the browser.
// Usage: node scripts/test-wasm.mjs [path/to/app.wasm]
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getSample } from "../site/js/samples.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const wasmPath = process.argv[2] || path.join(root, "dist", "app.wasm");
const mod = await WebAssembly.compile(fs.readFileSync(wasmPath));
const ex = (await WebAssembly.instantiate(mod, {})).exports;
if (ex.__wasm_call_ctors) ex.__wasm_call_ctors();
const CAP = 8 * 1024 * 1024;

function run(fn, txt) {
  const bytes = new TextEncoder().encode(txt);
  const ip = ex.blood_alloc(Math.max(bytes.length, 1), 16) >>> 0;
  const op = ex.blood_alloc(CAP, 16) >>> 0;
  new Uint8Array(ex.memory.buffer).set(bytes, ip);
  const t0 = performance.now();
  const n = ex[fn](ip, bytes.length, op, CAP);
  const ms = performance.now() - t0;
  if (n < 0) throw new Error(`${fn} returned ${n}`);
  const out = JSON.parse(new TextDecoder().decode(new Uint8Array(ex.memory.buffer, op, n)));
  ex.blood_free(ip, bytes.length + 1);
  ex.blood_free(op, CAP);
  return { out, ms };
}

let failed = 0;
for (const [tool, fn] of [
  ["access", "analyze_access"],
  ["fail2ban", "analyze_fail2ban"],
  ["certs", "analyze_certs"],
  ["csv", "analyze_csv"],
]) {
  try {
    const { out, ms } = run(fn, getSample(tool));
    console.log(`${tool.padEnd(9)} ${ms.toFixed(1).padStart(6)} ms  ${JSON.stringify(out).slice(0, 150)}…`);
  } catch (e) {
    failed++;
    console.error(`${tool} FAILED: ${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
