# repro-capsule

[![CI](https://github.com/meat-daemon-404/repro-capsule/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/meat-daemon-404/repro-capsule/actions/workflows/ci.yml)
[![GitHub Pages](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-f7f5f0?labelColor=2b2622)](https://meat-daemon-404.github.io/repro-capsule/)
[![License: MIT](https://img.shields.io/badge/License-MIT-8fb38f?labelColor=2b2622)](LICENSE)

**Live Demo & Sample Exports:** https://meat-daemon-404.github.io/repro-capsule/ · [HTTP Replay Diff](https://meat-daemon-404.github.io/repro-capsule/replay-diff.html) · [Postman v2.1](https://meat-daemon-404.github.io/repro-capsule/checkout-500-race.postman_collection.json) · [OpenAPI 3.0.3](https://meat-daemon-404.github.io/repro-capsule/checkout-500-race.openapi.json) · [Playwright Mock](https://meat-daemon-404.github.io/repro-capsule/checkout-500-race.mock.spec.mjs)

**ShadowPlay for Developers** — a zero-dependency, local-first 60-second multimodal bug ring buffer, secret/JWT/PII redacting SHA-256 forensic bundle exporter, HAR/cURL/fetch importer, MCP JSON-RPC server, and Warp-styled dark timeline viewer.

- **0 external npm dependencies** (pure Node.js `>=20` ESM + vanilla HTML/CSS/JS)
- **0 external CDNs** (strict `default-src 'self'` CSP, inline SVG frame thumbnails & waterfall bars)
- **Deterministic SHA-256 integrity** (canonical sorted-key JSON digest + tamper detection)
- **Automatic secret redaction** (Bearer/Basic auth, JWTs, `sk-*` / `pk_*` / `gh*_*` / `AKIA*` / `AIza*` / `xox*-*`, Cookies, `Authorization` headers, query secrets, private keys, and password fields scrubbed on freeze)

![repro-capsule local forensic viewer](docs/screenshot.png)

## Why

When a flaky race condition or 500 error happens once, recreating it wastes hours. `repro-capsule` keeps a bounded rolling 60-second buffer of console logs, HTTP/CDP network calls, DOM actions, runtime errors, git dirty status snapshots, and lightweight SVG frame thumbnails. The moment something breaks, it freezes the window into an immutable, redacted, SHA-256 checksummed `.capsule.json` bundle that both humans and coding agents can inspect and replay.

## Quickstart

No `npm install` required.

```bash
# Launch the local Warp-styled forensic viewer (opens pre-populated with 2 demo capsules)
node src/cli.js serve --port 4317
```

Open `http://127.0.0.1:4317`.

### CLI Commands

```bash
# Generate the deterministic sample demo capsule
node src/cli.js demo --out artifacts/checkout-500-race.capsule.json

# Import a browser DevTools HAR 1.2 file into a redacted, SHA-256 sealed capsule
node src/cli.js import-har session.har --out artifacts/session.capsule.json --title "Checkout HAR trace"
# (Static assets like CSS/JS/images/fonts are filtered by default; pass --include-static to keep them.)

# Import pasted cURL commands or JS fetch() snippets (no eval, auto-redacted & SHA-256 sealed)
node src/cli.js import-curl req.sh --out artifacts/curl.capsule.json
node src/cli.js import-fetch req.js --out artifacts/fetch.capsule.json

# Run recursive secret/JWT/PII redaction with a zero-secret audit ledger
node src/cli.js redact raw.json --out clean.json --ledger

# Generate a zero-CDN side-by-side HTTP replay diff HTML report (or JSON)
node src/cli.js replay-diff checkout-500-race auth-token-expiry-loop --out replay-diff.html

# Freeze a custom JSON event array into a redacted, SHA-256 sealed capsule
node src/cli.js freeze --input events.json --out bug.capsule.json --title "Checkout race" --window-ms 60000

# Verify SHA-256 integrity & detect tampering (exits 0 if valid, 1 if tampered)
node src/cli.js verify artifacts/checkout-500-race.capsule.json

# Export a runnable reproduction artifact (markdown | playwright | playwright-mock | curl | fetch | postman | openapi | graphql)
# Includes HTTP Request Timing Summary Table + P50/P95/Max latency stats
node src/cli.js export artifacts/checkout-500-race.capsule.json --format markdown
node src/cli.js export checkout-500-race --format playwright --out repro.spec.mjs
node src/cli.js export checkout-500-race --format playwright-mock --out repro.mock.spec.mjs
node src/cli.js export checkout-500-race --format graphql --out graphql.json
node src/cli.js export checkout-500-race --format curl --out repro.sh
node src/cli.js export checkout-500-race --format fetch --out repro.mjs
node src/cli.js export checkout-500-race --format postman --out collection.postman_collection.json
node src/cli.js export checkout-500-race --format openapi --out api.openapi.json

# List available capsules
node src/cli.js list --dir artifacts

# Start the stdio JSON-RPC 2.0 MCP server for AI coding agents
node src/cli.js mcp --dir artifacts
```

## Architecture

```text
src/
  core/
    ring_buffer.js   Rolling time-windowed multimodal ring buffer (age, count, frame, byte caps)
    redactor.js      Cycle-safe recursive secret scrubber with rule audit stats
    capsule.js       Canonical JSON serializer, SHA-256 freezer/verifier, built-in demo capsules
    har_importer.js  HAR 1.2 -> redacted sealed capsule importer (static filter, timing phases, 5xx errors)
    api_export.js    Postman Collection v2.1 & OpenAPI 3.0.3 stub exporters
    graphql_mock.js  GraphQL operation parser/redactor & Playwright page.route mock replay exporter
    mcp_export.js    Markdown/Playwright/curl/mock/GraphQL generators + P50/P95 stats + stdio JSON-RPC 2.0 MCP server
  server.js          Pure node:http REST API + strict CSP static viewer server
  cli.js             Unified CLI (serve, demo, freeze, verify, export, list, mcp)
public/
  index.html         Warp-styled zero-CDN forensic viewer
  styles.css         Warm charcoal (#2b2622) DESIGN.md token stylesheet
  app.js             Filmstrip scrubber, SVG waterfall, git diff, inspector, ticket/MCP tabs
```

## MCP Tools (JSON-RPC 2.0 over stdio)

| Tool | Purpose |
| --- | --- |
| `list_capsules` | List available frozen bundles with event counts, errors, git branch, and SHA-256 validity |
| `get_capsule_summary` | Return environment, git dirty snapshot, integrity check, redaction stats, and failed/slow HTTP calls |
| `query_capsule_events` | Filter events by `type`, `severity`, `search`, `status_min`, `offset`, and `limit` |
| `export_repro_script` | Generate a `markdown` ticket, `playwright` / `playwright-mock` spec, `curl` / `fetch` script, `postman`, `openapi`, or `graphql` report |

Add to any MCP client config:

```json
{
  "mcpServers": {
    "repro-capsule": {
      "command": "node",
      "args": ["src/cli.js", "mcp", "--dir", "artifacts"]
    }
  }
}
```

## Verification

```bash
npm run check
node --test test/*.test.js
node src/cli.js verify artifacts/checkout-500-race.capsule.json
```

Expected output for the bundled sample capsule:

```text
{
  "id": "checkout-500-race",
  "valid": true,
  "formatValid": true,
  "shaMatch": true,
  "eventCountMatch": true,
  "eventCount": 26,
  "reason": "ok"
}
```

## Design System

The local viewer UI follows the warm dark developer terminal palette documented in [`DESIGN.md`](DESIGN.md) (`#2b2622` canvas, `#383330` soft surface, `#3f3a36` hairlines, `#f7f5f0` primary ink & tight `3px` buttons, monospace technical rows, and subtle italic serif accents) with zero external fonts or CDNs.

## License

[MIT](LICENSE)
