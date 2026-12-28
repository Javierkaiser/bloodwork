# Bloodwork

**A local analysis lab that runs entirely in your browser.** Drop in an access log, a fail2ban log, a bundle of PEM certificates or a CSV file — the parsing and analysis happen inside a WebAssembly module compiled with [Blood](https://github.com/anomalyco/blood). Nothing is uploaded; there is no backend and no telemetry.

**Live:** https://fierce-hutch-z9t8.here.now/ · **Repo:** https://github.com/Javierkaiser/bloodwork

## Tools

| Tool | Input | What you get |
| --- | --- | --- |
| **Access log** | Apache / Nginx combined format | Lines parsed, bytes, method mix, status classes, top IPs, paths and user agents, 404 scanners, requests per minute timeline |
| **Fail2ban** | `fail2ban.log` | Jails, failures, bans, unbans, most-banned IPs, currently active bans |
| **Certificates** | One or more PEM certificates | Subject CN, issuer CN, NotBefore / NotAfter, days remaining, expired / warning / ok badge |
| **CSV** | Any delimited text | Delimiter and header detection, inferred column types, distinct / empty, min / max / average, top values |

Every tool ships with a synthetic sample so the page is useful with one click.

## How it works

Blood owns everything except the browser plumbing: the analyzers, the copy, the page
markup, the session state, the result renderers and the synthetic samples are all
compiled into `dist/app.wasm`. The only JavaScript left is `site/js/host.js` (~80 lines):
it instantiates the module, forwards DOM events and does what a wasm module cannot do
in a tab — reading a `File`, handling drag & drop, and downloading a Blob.

### Exports

```
# analysis (JSON out, unchanged contract)
analyze_access(in_ptr, in_len, out_ptr, out_cap) -> i64
analyze_fail2ban(in_ptr, in_len, out_ptr, out_cap) -> i64
analyze_certs(in_ptr, in_len, out_ptr, out_cap) -> i64
analyze_csv(in_ptr, in_len, out_ptr, out_cap) -> i64

# UI protocol
bw_open(state_ptr, state_cap, now_ms) -> u64          # session block -> handle (0 = failure)
bw_html(handle, out_ptr, out_cap) -> i32              # full #app markup for the current state
bw_action(handle, act, arg, input, out) -> i32        # apply one UI action, rewrite #app
bw_export(handle, out_ptr, out_cap) -> i32            # pretty JSON of the last result (0 = none)
```

Each `analyze_*` takes UTF-8 input and writes a JSON report into the caller buffer and
returns its length (negative on error). The UI protocol works the same way: the session
block is allocated by the host with `blood_alloc` (16-byte header + UTF-8 JSON state, since
Blood has no mutable globals), and `bw_action` returns `0` when nothing visible changed,
`> 0` with the length of the new `#app` markup written into `out`, or negative on error.

Actions are `tool:<key>`, `sample`, `input` (file text), `paste:toggle`, `paste:run`,
`drop:over`, `drop:leave`, `file:error`, `file:too_large`. The host holds no UI state and
no copy: `index.html` is head + CSS link + an empty `<div id="app">` + one `<script>` tag.

### Layout

- `main.blood` — the four `analyze_*` exports
- `access.blood`, `fail2ban.blood`, `certs.blood`, `csv.blood` — parsers, analyzers and JSON serializers per tool
- `fmt.blood`, `shared.blood` — formatting helpers (`esc`, `fmtBytes`, `fmtDate`, `n`, `pct`) and shared types
- `samples.blood` — mulberry32 PRNG and the four deterministic sample generators
- `ui/` — `tools.blood` (per-tool copy), `widgets.blood` (`cards`, `rankList`, `timeline`), `render.blood` (the four result renderers), `shell.blood` (header, hero, panel, drop zone, paste box, footer), `session.blood` (state + action dispatch), `protocol.blood` (the wasm exports)

Base64 and DER/PEM parsing are implemented in the Blood source itself — no dependencies.
`site/css/app.css` is the source of truth for the look and is untouched by the UI port.

## Build

Requirements: [Blood](https://github.com/anomalyco/blood) (tested with 0.0.25) and Node 22+ for the smoke test.

```bash
./scripts/build.sh
```

That compiles the package to `dist/app.wasm`, copies `site/` over `dist/`, and runs `scripts/test-wasm.mjs` against the built module. The first WebAssembly build compiles the standard library and takes several minutes; later builds reuse the cache.

Run the module outside the browser:

```bash
node scripts/test-wasm.mjs dist/app.wasm
```

Run Blood's own unit tests and linter:

```bash
blood test
blood lint
```

## Publish

```bash
./scripts/publish.sh
```

Publishes `dist/` to here.now using the API key in `~/.herenow/credentials` and reuses the slug stored in `.herenow/state.json`.

## Project layout

```
main.blood            Blood: the four analyze_* exports
access.blood          access-log parser, analyzer and JSON serializer
fail2ban.blood        fail2ban log analyzer
certs.blood           PEM/DER certificate parser and analyzer
csv.blood             delimiter sniffing, typing and column stats
samples.blood         mulberry32 PRNG + the four sample generators
fmt.blood             esc, fmtBytes, fmtDate, n, pct and number formatting
shared.blood          types shared by analyzers and renderers
ui/tools.blood        per-tool copy (title, sub, drop hints, export name)
ui/widgets.blood      cards, rankList, timeline, export row
ui/render.blood       the four result renderers
ui/shell.blood        header, hero, panel, drop zone, paste box, footer
ui/session.blood      session state and action dispatch
ui/protocol.blood     bw_open / bw_html / bw_action / bw_export
*_tests.blood         sibling Blood unit tests
package.blood         package metadata and FFI symbol list
site/index.html       head + CSS link + empty #app + host script
site/js/host.js       wasm host: events in, markup out, Blob download
site/css/app.css      stylesheet (source of truth for the look)
dist/                 built output: app.wasm + site assets
scripts/build.sh      compile wasm, assemble dist, smoke test
scripts/test-wasm.mjs Node harness around the wasm exports
scripts/publish.sh    publish dist/ to here.now
```

## License

MIT
