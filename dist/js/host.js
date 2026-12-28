// Bloodwork host: loads the wasm module and forwards browser events to it.
// Every string, sample and rendered node lives in Blood (see README, "How it works").
const OUT_CAP = 8 << 20;
const STATE_CAP = 16 << 20;
const enc = new TextEncoder();
const dec = new TextDecoder();
const app = document.getElementById("app");
let ex, handle, outPtr;

const alloc = (bytes) => {
  const p = ex.blood_alloc(Math.max(bytes.length, 1), 16) >>> 0;
  new Uint8Array(ex.memory.buffer).set(bytes, p);
  return p;
};
const free = (p, len) => ex.blood_free(p, len + 1);

function send(action, arg = "", input = "") {
  const a = enc.encode(action), g = enc.encode(arg), i = enc.encode(input);
  const ap = alloc(a), gp = alloc(g), ip = alloc(i);
  const n = ex.bw_action(handle, ap, a.length, gp, g.length, ip, i.length, outPtr, OUT_CAP);
  free(ap, a.length); free(gp, g.length); free(ip, i.length);
  if (n < 0) console.error("bw_action", action, n);
  if (n > 0) show(n);
}

function show(n) {
  app.innerHTML = dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n));
  const f = app.querySelector("[autofocus]");
  if (f) f.focus();
}

function readFile(file) {
  file.text().then((text) => send("input", file.name, text), () => send("file:error"));
}

function download(name) {
  const n = ex.bw_export(handle, outPtr, OUT_CAP);
  if (n <= 0) return;
  const blob = new Blob([dec.decode(new Uint8Array(ex.memory.buffer, outPtr, n))], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name || "bloodwork.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

const mod = await WebAssembly.instantiate(await (await fetch("app.wasm")).arrayBuffer(), {});
ex = mod.instance.exports;
if (ex.__wasm_call_ctors) ex.__wasm_call_ctors();
outPtr = ex.blood_alloc(OUT_CAP, 16) >>> 0;
handle = ex.bw_open(BigInt(ex.blood_alloc(STATE_CAP, 16) >>> 0), BigInt(STATE_CAP), BigInt(Date.now()));
show(ex.bw_html(handle, outPtr, OUT_CAP));

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-act]");
  if (!el) return;
  const act = el.dataset.act;
  if (act === "pick") return document.getElementById("file").click();
  if (act === "export") return download(el.dataset.export);
  const from = el.dataset.from;
  send(act, el.dataset.arg || "", from ? (document.querySelector(from)?.value ?? "") : "");
});

document.addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && e.target.closest("#drop")) {
    e.preventDefault();
    document.getElementById("file").click();
  }
});

document.addEventListener("change", (e) => {
  if (e.target.matches("#file") && e.target.files[0]) readFile(e.target.files[0]);
});

document.addEventListener("dragenter", (e) => { e.preventDefault(); send("drop:over"); });
document.addEventListener("dragover", (e) => { e.preventDefault(); send("drop:over"); });
document.addEventListener("dragleave", (e) => { if (!e.relatedTarget) send("drop:leave"); });
document.addEventListener("drop", (e) => {
  e.preventDefault();
  send("drop:leave");
  const file = e.dataTransfer?.files?.[0];
  if (file) readFile(file);
});
