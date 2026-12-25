# AGENTS.md — mcp-schema-diff

Zero-dependency Node 22 ESM CLI, library, and GitHub Action diffing MCP `tools/list` schemas, SemVer bumps, and prompt-injection drift.

## 1. Architecture & Key Paths
- `src/diff.js` — input normalizer, schema diff engine, SemVer classifier (`MAJOR`/`MINOR`/`PATCH`/`NONE`), and poisoning detector (ESM export).
- `bin/mcp-schema-diff.js` — CLI entrypoint (`--before`, `--after`, `--format`, `--fail-on`).
- `test/diff.test.js` — `node --test` unit and integration suite.
- `examples/` — diff fixtures (`before.json`, `after_safe.json`, `after_breaking.json`, `after_injection.json`).
- `action.yml` & `.github/workflows/ci.yml` — GitHub Action definition and CI workflow.

## 2. Verification Commands
- `npm run check` — syntax-checks `src/diff.js`, `bin/mcp-schema-diff.js`, and `test/diff.test.js`.
- `npm test` — runs `node --test`.
- Smoke checks: `npm run smoke:safe` (exit `0`), `npm run smoke:breaking` (exit `1`), and `npm run smoke:injection` (exit `1`).

## 3. Non-Negotiable Invariants
- **Zero dependencies & Node >= 22**: use Node 22 ESM built-ins only; never add runtime dependencies.
- **Deterministic diff & CI gates**: preserve SemVer classification, `--fail-on` (`breaking`/`security`) exit codes, and JSON/table/markdown formats.
- **No retired subscription copy**: never introduce retired monthly subscription wording in docs, CLI output, or fixtures.
- **Public OPSEC hygiene**: never commit internal Drive IDs, private emails/drafts, local filesystem paths, secrets, or personal identifying info.
