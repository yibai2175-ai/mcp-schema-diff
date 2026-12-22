# mcp-schema-diff

[![CI](https://github.com/yibai2175-ai/mcp-schema-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/mcp-schema-diff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-339933.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)

Zero-dependency **Node 22 ESM** CLI, library, and GitHub Action to diff Model Context Protocol (MCP) `tools/list` schemas, recommend SemVer bumps (`MAJOR` | `MINOR` | `PATCH` | `NONE`), and detect **prompt-injection / tool-poisoning drift** before shipping.

- **Live MCP Server:** https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/
- **Browser Tool:** https://yibai2175-ai.github.io/tools/mcp-schema-diff/
- **Pack 06 v6.0:** https://yibai4.gumroad.com/l/wzhtph

## Visual Preview & Case Study

![Auditing Remote MCP Servers for Tool Poisoning, SSRF, and RFC 9728 Pitfalls](https://yibai2175-ai.github.io/assets/devto/fig_5333123.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

## Features

- **Flexible Input Normalization:** Compares local JSON files (`--before`, `--after`) or live HTTP(S) URLs (`--before-url`, `--after-url`), supporting:
  - `{ "tools": [...] }`
  - `{ "result": { "tools": [...] } }` (JSON-RPC 2.0 envelope)
  - `[...]` (bare array)
  - Live Streamable HTTP `POST tools/list` JSON-RPC endpoints (auto-fallback from `GET`, including SSE `data:` frames)
- **Breaking Changes (`MAJOR`):**
  - Removed tool
  - Removed input parameter
  - Newly required parameter (added required or optional → required)
  - Narrowed JSON Schema `type` (including `number` → `integer`, union contraction, incompatible change, or adding a `type` constraint)
  - Narrowed JSON Schema `enum` (removing a value or adding a new `enum` constraint)
  - Removed `default` fallback on a required parameter
  - Recursive nested object `properties` diffing
- **Backward-Compatible Additions (`MINOR`):**
  - Added tool
  - Added optional parameter
  - Required parameter relaxed to optional
  - Widened JSON Schema `type` (e.g., `integer` → `number`, `string` → `["string", "null"]`)
  - Widened JSON Schema `enum` (new value added or `enum` constraint removed)
- **Drift & Security Alerts (`PATCH` / `SECURITY_ALERT`):**
  - Tool and parameter description changes (`PATCH`)
  - Newly introduced prompt-injection / tool-poisoning drift (`SECURITY_ALERT`):
    - `ignore previous` / disregard-instructions overrides
    - `<system>` / `<instructions>` control tags
    - `exfiltrate` directives
    - Outbound HTTP exfiltration (`send to http...`, `upload ... https://...`)
    - Shell download/exec hints (`curl `, `wget `)
    - `base64` payload instructions
    - `IMPORTANT:` override directives
    - Sensitive credential/system paths (`~/.ssh`, `/etc/passwd`, `id_rsa`, `.aws/credentials`)
    - Hidden Unicode bidi overrides and zero-width characters (e.g. `U+200B`, `U+202E`), rendered visibly as `[U+XXXX]`
- **CI-Ready Outputs & Policy Gates:**
  - `--format table | json | markdown`
  - `--fail-on breaking | security | any | none` (exit `1` when triggered, `0` on pass, `2` on input/runtime error)

## Quick Start

Requires Node.js `>=22`. Zero `npm install` needed.

```bash
git clone https://github.com/yibai2175-ai/mcp-schema-diff.git
cd mcp-schema-diff

# Detect breaking changes (exits 1)
node bin/mcp-schema-diff.js \
  --before examples/before.json \
  --after examples/after_breaking.json \
  --format table \
  --fail-on breaking

# Verify backward-compatible additions (exits 0)
node bin/mcp-schema-diff.js \
  --before examples/before.json \
  --after examples/after_safe.json \
  --format markdown \
  --fail-on breaking

# Catch prompt-injection / tool-poisoning drift (exits 1)
node bin/mcp-schema-diff.js \
  --before examples/before.json \
  --after examples/after_injection.json \
  --format table \
  --fail-on security
```

### Comparing Live HTTP Endpoints

```bash
node bin/mcp-schema-diff.js \
  --before-url https://staging.example.com/mcp \
  --after-url https://prod.example.com/mcp \
  --header "Authorization: Bearer $TOKEN" \
  --format json \
  --fail-on breaking
```

`--method auto` (default) attempts `GET` first for static JSON snapshots and automatically falls back to a JSON-RPC 2.0 `POST tools/list` request (handling both JSON and SSE responses). Use `--method get` or `--method post` to pin the transport.

## CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--before <path>` | — | Baseline MCP `tools/list` JSON file |
| `--after <path>` | — | Candidate MCP `tools/list` JSON file |
| `--before-url <url>` | — | Baseline HTTP(S) URL (JSON snapshot or live MCP endpoint) |
| `--after-url <url>` | — | Candidate HTTP(S) URL (JSON snapshot or live MCP endpoint) |
| `--format <mode>` | `table` | Output format: `table`, `json`, or `markdown` |
| `--fail-on <policy>` | `breaking` | Exit `1` on: `breaking`, `security`, `any`, or `none` |
| `--method <mode>` | `auto` | HTTP method for URL inputs: `auto`, `get`, or `post` |
| `--header <k:v>` | — | Extra HTTP header for URL requests (repeatable) |
| `--timeout <ms>` | `15000` | HTTP request timeout in milliseconds |
| `-v, --version` | — | Print version |
| `-h, --help` | — | Show help |

### Exit Codes

- `0`: Passed policy gate (or `--fail-on none`)
- `1`: Policy gate triggered (`breaking`, `security`, or `any`)
- `2`: Invalid CLI arguments, unreadable file, malformed JSON, or HTTP error

## Library API (Node 22 ESM)

```js
import {
  diffSchemas,
  loadToolsFromFile,
  fetchToolsFromUrl,
  formatReport,
  scanTextForSecurityAlerts,
} from './src/diff.js';

const before = await loadToolsFromFile('./examples/before.json');
const after = await loadToolsFromFile('./examples/after_injection.json');

const report = diffSchemas(before, after, {
  beforeSource: 'before.json',
  afterSource: 'after_injection.json',
  failOn: 'security',
});

console.log(report.recommendedBump);       // "PATCH"
console.log(report.summary.securityAlerts); // 8
console.log(report.failed);                // true
console.log(formatReport(report, 'markdown'));
```

## GitHub Action

```yaml
name: MCP Schema Gate
on: [pull_request]

jobs:
  schema-diff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Diff MCP tools/list schemas
        uses: yibai2175-ai/mcp-schema-diff@v1.0.0
        with:
          before: examples/before.json
          after: examples/after_safe.json
          format: markdown
          fail-on: breaking
```

Action outputs: `semver-bump`, `breaking-count`, `addition-count`, `patch-count`, `security-alert-count`, and `failed`. A full Markdown report is appended to `$GITHUB_STEP_SUMMARY`.

## Examples Included

- `examples/before.json` — baseline JSON-RPC `{ result: { tools: [...] } }` snapshot
- `examples/after_breaking.json` — `{ tools: [...] }` demonstrating removed tool, removed param, newly required param, narrowed type/enum, and removed default on required param
- `examples/after_safe.json` — bare array `[...]` demonstrating added tool, optional param, widened type/enum, and safe description edits
- `examples/after_injection.json` — JSON-RPC snapshot demonstrating prompt-injection / tool-poisoning drift (including hidden Unicode bidi/zero-width characters)

## Development

```bash
npm run check
node --test
```

## Ecosystem

- **Live MCP Server:** [ActionBridge MCP](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/)
- **Interactive Browser Tool:** [MCP Schema Diff Web UI](https://yibai2175-ai.github.io/tools/mcp-schema-diff/)
- **Toolkit & Templates:** [Pack 06 v6.0 on Gumroad](https://yibai4.gumroad.com/l/wzhtph)

---

## Live Playground & 40-Server 2026 Benchmark

Test real Streamable HTTP MCP workflows and inspect live compliance findings across **40 remote MCP servers** (`28` OAuth, `12` public):

- **Empirical Headline Stats (2026-12-22):** **`182/286` applicable checks PASS (`63.6%`)** · **`3/40` (`7.5%`) perfect `7/7`** (`ActionBridge MCP`, `WorkOS`, `Firecrawl`) · **`34/40` (`85.0%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`23/40` (`57.5%`)** failing `OPTIONS` CORS preflight · **`22/40` (`55.0%`)** failing `/mcp/` trailing-slash safety · **`5/28` (`17.9%`)** invalid/missing RFC 9728 Protected Resource Metadata · **`7/14` (`50.0%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the 10-public-server token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 12-Tool MCP Playground** (zero API key) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) |
| **40-Server 2026 Compliance Benchmark Report** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) |
| **Free CORS / HTTP 308 / RFC 9728 Middleware Generator** | [yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/](https://yibai2175-ai.github.io/tools/mcp-cors-308-middleware-generator/) |
| **Pack 06 — Production MCP & OAuth 2.1 Server Kit** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **48h Done-For-You MCP Migration Sprint** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License

MIT © 2026 ActionBridge Labs — Yibai Studio (`yibai2175@gmail.com`)
