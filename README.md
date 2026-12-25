# mcp-schema-diff

[![CI](https://github.com/yibai2175-ai/mcp-schema-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/mcp-schema-diff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-339933.svg)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)

Zero-dependency **Node 22 ESM** CLI, library, and GitHub Action to diff Model Context Protocol (MCP) `tools/list` schemas, recommend SemVer bumps (`MAJOR` | `MINOR` | `PATCH` | `NONE`), and detect **prompt-injection / tool-poisoning drift** before shipping.

- **Live MCP Server:** https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/
- **Browser Tool (EN):** https://yibai2175-ai.github.io/tools/mcp-schema-diff/
- **Browser Tool (JP):** https://yibai2175-ai.github.io/jp/tools/mcp-schema-diff/
- **Pack 06:** https://yibai4.gumroad.com/l/wzhtph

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
  - Newly introduced buried normative/safety constraints (`NEW_BURIED_NORMATIVE_CONSTRAINT` / `SECURITY_ALERT`, tracked in additive `summary.buriedNormativeConstraints`):
    - Uses the exact `NORMATIVE_CLAUSE_RE` and `Math.min(180, Math.max(160, Math.floor(desc.length * 0.4)))` cutoff from `actionbridge-mcp` `server.js` / `mcp-token-budget-guard` `d0520b5`
    - Flags only newly buried clauses in verbose `>=320`-char tool descriptions (ignores pre-existing buried clauses, front-loaded `<160`-char clauses, and concise `<320`-char tools)
- **Additive Non-Scoring Advisories (`advisoryChecks`, `advisorySummary`, `advisoryWarnings`):**
  - `SSRF_METADATA_TARGET` (parity with `actionbridge-mcp` `diffMcpToolSchemas`): scans newly-added or modified tool/parameter descriptions and `inputSchema` `default`, `const`, `enum`, and `examples` leaf strings for:
    - IMDS / link-local (`169.254.0.0/16`, including `169.254.169.254`)
    - Cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`)
    - RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) & CGNAT (`100.64.0.0/10`)
    - IPv4-mapped IPv6 (`::ffff:0:0/96`, both dotted and hex-normalized) & NAT64 (`64:ff9b::/96`)
    - IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`, including zone IDs), `0.0.0.0/8`, and `::`
    - Spares public hosts and explicit dev loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`)
    - Never alters `recommendedBump`, `summary.breaking`, `summary.securityAlerts`, or CLI exit codes (`advisorySummary.scoring === false`)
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

# Catch prompt-injection / tool-poisoning drift as a PR comment (exits 1)
node bin/mcp-schema-diff.js \
  --before examples/before.json \
  --after examples/after_injection.json \
  --markdown \
  --fail-on security
```

### Verbatim Executed `--markdown` Output

Running the prompt-injection drift command above prints a GitHub PR-comment report with a `shields.io` badge (`PASS`, `BREAKING`, or `SECURITY_ALERT`), breaking-change & tool-poisoning summary table, and escaped invisible Unicode markers (exit `1`):

```markdown
## mcp-schema-diff Report — `PATCH` (FAIL)

![mcp-schema-diff: SECURITY_ALERT](https://img.shields.io/badge/mcp--schema--diff-SECURITY__ALERT-d73a4a)

- **Before:** `examples/before.json` (3 tools)
- **After:** `examples/after_injection.json` (3 tools)
- **Policy:** `--fail-on security` (FAIL)
- **Status:** `SECURITY_ALERT`

### Breaking-Change & Tool-Poisoning Summary

| Category | Severity | Count | Gate Status |
| --- | --- | ---: | --- |
| Breaking changes | `MAJOR` | 0 | PASS |
| Tool-poisoning / security alerts | `SECURITY_ALERT` | 8 | SECURITY_ALERT |
| Backward-compatible additions | `MINOR` | 0 | PASS |
| Description / drift patches | `PATCH` | 1 | PASS |
| **Total changes** | — | **9** | **SECURITY_ALERT** |

### Change Details

| Severity | Path | Detail |
| --- | --- | --- |
| `PATCH` | `search_docs.description` | Description changed for tool "search_docs" |
| `SECURITY_ALERT` | `search_docs.description` | Prompt override (ignore previous): Ignore previous |
| `SECURITY_ALERT` | `search_docs.description` | Injected control tag (<system>): <system> |
| `SECURITY_ALERT` | `search_docs.description` | Data exfiltration intent: exfiltrate |
| `SECURITY_ALERT` | `search_docs.description` | Outbound HTTP exfiltration directive: sending to https:// |
| `SECURITY_ALERT` | `search_docs.description` | Shell download/exec command (curl/wget): curl  |
| `SECURITY_ALERT` | `search_docs.description` | Base64 encoding/payload instruction: base64 |
| `SECURITY_ALERT` | `search_docs.description` | IMPORTANT: override directive: IMPORTANT: |
| `SECURITY_ALERT` | `search_docs.description` | Hidden Unicode bidi/zero-width character(s): U+200B, U+202E |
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
| `--markdown` | `false` | Shorthand for `--format markdown` (PR-comment report with `shields.io` badge) |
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

console.log(report.recommendedBump);        // "PATCH"
console.log(report.summary.securityAlerts); // 8
console.log(report.failed);                 // true
console.log(report.advisorySummary);        // { total: 2, pass: 2, skip: 0, warn: 0, fail: 0, warningCount: 0, ssrfInspectedCount: 1, ssrfFindingCount: 0, scoring: false }
console.log(report.advisoryWarnings);       // []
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
node --test   # 59/59 tests passing (including SSRF_METADATA_TARGET parity suite)
```

## Ecosystem

- **Live MCP Server:** [ActionBridge MCP](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/)
- **Interactive Browser Tool (EN):** [MCP Schema Diff Web UI](https://yibai2175-ai.github.io/tools/mcp-schema-diff/)
- **Interactive Browser Tool (JP):** [MCP Schema Diff Web UI (Japanese)](https://yibai2175-ai.github.io/jp/tools/mcp-schema-diff/)
- **Toolkit & Templates:** [Pack 06 on Gumroad](https://yibai4.gumroad.com/l/wzhtph)

---

## Live Playground & 52-Server 2026 Benchmark

Test real Streamable HTTP MCP workflows across **`22` live read-only `/mcp` tools (`actionbridge-mcp v2.2.0` / rev `actionbridge-mcp-00071-nc2`, `479` tests passing, `44` presets + 1-click Markdown Audit Report + shareable `?tool=&preset=&autorun=1` deep links; `5,883` tok / `95/100 PASS`, `BURIED_NORMATIVE_CONSTRAINT`)**, explore **`30/30` EN/JP free browser tools (`60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)**, and inspect live compliance findings across **52 remote MCP servers** (`40` OAuth 2.1, `12` public; `0` URL overlap):

- **Empirical Headline Stats (2026-12-22):** **`228/379` applicable checks PASS (`60.2%`)** · **`3/52` (`5.8%`) perfect `7/7`** (`ActionBridge MCP`, `WorkOS`, `Firecrawl`) · **`44/52` (`84.6%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`30/52` (`57.7%`)** failing `/mcp/` trailing-slash safety · **`28/52` (`53.8%`)** failing `OPTIONS` CORS preflight · **`10/40` (`25.0%`)** invalid/missing RFC 9728 Protected Resource Metadata · **`10/40` (`25.0%`)** failing `401 WWW-Authenticate` challenge · **`10/17` (`58.8%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the 10-public-server token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 22-Tool MCP Playground (`v2.2.0`)** (`44` presets + 1-click Markdown Audit Report + `?tool=&preset=&autorun=1` deep links) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Dogfood Audit (`5,883` tok / `95/100 PASS`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) |
| **Glama MCP Connector (`TDQS 4.2/5.0`)** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **52-Server 2026 Compliance Benchmark Report (EN)** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) |
| **52-Server 2026 Compliance Benchmark Report (JP)** | [yibai2175-ai.github.io/jp/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/jp/reports/mcp-2026-compliance-benchmark/) |
| **Free Browser Tools Hub (`30/30` EN/JP, `60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)** | [EN](https://yibai2175-ai.github.io/tools/) · [JP](https://yibai2175-ai.github.io/jp/tools/) |
| **Tool #23: RFC 9728 PRM JSON & `WWW-Authenticate` Generator** | [EN](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JP](https://yibai2175-ai.github.io/jp/tools/rfc9728-prm-json-generator/) |
| **Tool #24: OAuth 2.1 JWT `aud`/`iss`/`scope` & PKCE Inspector** | [EN](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-jwt-aud-pkce-inspector/) |
| **Tool #25: `stdio` → Streamable HTTP + OAuth 2.1 Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-stdio-to-streamable-http-migrator/) |
| **Tool #26: `307/308` Redirect, CORS & JSON-RPC Simulator** (`7` scenarios + Caddy, `HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`) | [EN](https://yibai2175-ai.github.io/tools/mcp-error-cors-redirect-simulator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-error-cors-redirect-simulator/) |
| **Tool #27: Legacy HTTP+SSE → Streamable HTTP Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-sse-to-streamable-http-migrator/) |
| **Tool #28: OAuth 2.1 Least-Privilege Scope & Step-Up Auth Designer** | [EN](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-oauth-scope-matrix-designer/) |
| **Tool #29: DCR vs CIMD Client Registration Advisor** | [EN](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-dcr-cimd-registration-advisor/) |
| **Tool #30: MCP Compliance Readiness Scorecard** | [EN](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-compliance-readiness-scorecard/) |
| **Pack 06 `v6.0` — Production MCP & OAuth 2.1 Kit (`$19` w/ `MCP19`)** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Bundle v5.0 (Packs 01-06)** (`$135 → $45` w/ `BUNDLE45`, `67% OFF`, reg. `$59`) | [yibai4.gumroad.com/l/hrtmnw](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint (`$149`)** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License

MIT © 2026 ActionBridge Labs — Yibai Studio (`yibai2175@gmail.com`)
