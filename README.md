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

The core is a single Blood source file, `main.blood`, exporting four C-ABI functions:

```
analyze_access(in_ptr, in_len, out_ptr, out_cap) -> i64
analyze_fail2ban(in_ptr, in_len, out_ptr, out_cap) -> i64
analyze_certs(in_ptr, in_len, out_ptr, out_cap) -> i64
analyze_csv(in_ptr, in_len, out_ptr, out_cap) -> i64
```

Each takes UTF-8 input and writes a JSON report into the caller-provided buffer, returning its length (negative on error). The browser loads `dist/app.wasm`, copies the file bytes into linear memory with `blood_alloc`, calls the export and renders the JSON. Base64 and DER/PEM parsing are implemented in the Blood source itself — no dependencies.

The UI is plain HTML, CSS and ES modules: no framework, no build step, no fonts fetched from a CDN.

## Build

Requirements: [Blood](https://github.com/anomalyco/blood) (tested with 0.0.23) and Node 22+ for the smoke test.

```bash
./scripts/build.sh
```

That compiles `main.blood` to `dist/app.wasm`, copies `site/` over `dist/`, and runs `scripts/test-wasm.mjs` against the built module. The first WebAssembly build compiles the standard library and takes several minutes; later builds reuse the cache.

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
main.blood            Blood source: parsers + analyzers + exports
package.blood         package metadata and FFI symbol list
site/                 static site source (index.html, css/, js/)
dist/                 built output: app.wasm + site assets
scripts/build.sh      compile wasm, assemble dist, smoke test
scripts/test-wasm.mjs Node harness around the wasm exports
scripts/publish.sh    publish dist/ to here.now
```

## License

MIT
