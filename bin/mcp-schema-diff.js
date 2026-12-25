#!/usr/bin/env node
import { parseArgs } from 'node:util';
import {
  VERSION,
  VALID_FORMATS,
  VALID_FAIL_ON,
  loadToolsFromFile,
  fetchToolsFromUrl,
  diffSchemas,
  formatReport,
} from '../src/diff.js';

const HELP_TEXT = `mcp-schema-diff v${VERSION}
Zero-dependency Node 22 CLI to diff MCP tools/list schemas, recommend SemVer bumps,
detect prompt-injection / tool-poisoning drift, and emit non-scoring
SSRF_METADATA_TARGET advisories on newly-added or modified schema surfaces.

Usage:
  mcp-schema-diff --before <file> --after <file> [options]
  mcp-schema-diff --before-url <url> --after-url <url> [options]

Options:
  --before <path>          Baseline MCP tools/list JSON file
  --after <path>           Candidate MCP tools/list JSON file
  --before-url <url>       Baseline HTTP(S) URL (JSON or live MCP endpoint)
  --after-url <url>        Candidate HTTP(S) URL (JSON or live MCP endpoint)
  --format <mode>          Output format: table | json | markdown (default: table)
  --markdown               Shorthand for --format markdown (GitHub PR-comment report)
  --fail-on <policy>       Exit 1 on: breaking | security | any | none (default: breaking)
  --method <mode>          HTTP mode for URLs: auto | get | post (default: auto)
  --header <k:v>           Extra HTTP header for URL requests (repeatable)
  --timeout <ms>           HTTP request timeout in ms (default: 15000)
  -v, --version            Print version
  -h, --help               Show this help

Exit codes:
  0  Pass (or --fail-on none)
  1  Policy gate triggered (--fail-on breaking|security|any)
  2  Invalid arguments, unreadable input, malformed JSON, or HTTP error
`;

function parseHeaders(headerList) {
  const headers = {};
  for (const raw of headerList || []) {
    const idx = raw.indexOf(':');
    if (idx <= 0) {
      throw new Error(`Invalid --header "${raw}". Expected "Header-Name: value".`);
    }
    const key = raw.slice(0, idx).trim();
    const value = raw.slice(idx + 1).trim();
    if (!key) {
      throw new Error(`Invalid --header "${raw}". Header name cannot be empty.`);
    }
    headers[key] = value;
  }
  return headers;
}

async function run() {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: false,
      options: {
        before: { type: 'string' },
        after: { type: 'string' },
        'before-url': { type: 'string' },
        'after-url': { type: 'string' },
        format: { type: 'string' },
        markdown: { type: 'boolean', default: false },
        'fail-on': { type: 'string', default: 'breaking' },
        method: { type: 'string', default: 'auto' },
        header: { type: 'string', multiple: true },
        timeout: { type: 'string', default: '15000' },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n\n${HELP_TEXT}`);
    return 2;
  }

  const values = parsed.values;

  if (values.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const hasBeforeFile = Boolean(values.before);
  const hasBeforeUrl = Boolean(values['before-url']);
  const hasAfterFile = Boolean(values.after);
  const hasAfterUrl = Boolean(values['after-url']);

  if (hasBeforeFile && hasBeforeUrl) {
    process.stderr.write('Error: Specify either --before or --before-url, not both.\n');
    return 2;
  }
  if (hasAfterFile && hasAfterUrl) {
    process.stderr.write('Error: Specify either --after or --after-url, not both.\n');
    return 2;
  }
  if (!hasBeforeFile && !hasBeforeUrl) {
    process.stderr.write('Error: Missing baseline input (--before or --before-url).\n\n' + HELP_TEXT);
    return 2;
  }
  if (!hasAfterFile && !hasAfterUrl) {
    process.stderr.write('Error: Missing candidate input (--after or --after-url).\n\n' + HELP_TEXT);
    return 2;
  }

  if (values.markdown && values.format && values.format.toLowerCase() !== 'markdown') {
    process.stderr.write(
      `Error: Conflicting options --markdown and --format "${values.format}". Remove one or pass --format markdown.\n`
    );
    return 2;
  }

  const format = values.markdown ? 'markdown' : (values.format || 'table').toLowerCase();
  if (!VALID_FORMATS.includes(format)) {
    process.stderr.write(
      `Error: Invalid --format "${values.format}". Expected one of: ${VALID_FORMATS.join(', ')}.\n`
    );
    return 2;
  }

  const failOn = values['fail-on'].toLowerCase();
  if (!VALID_FAIL_ON.includes(failOn)) {
    process.stderr.write(
      `Error: Invalid --fail-on "${values['fail-on']}". Expected one of: ${VALID_FAIL_ON.join(', ')}.\n`
    );
    return 2;
  }

  const timeoutMs = Number(values.timeout);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    process.stderr.write(`Error: Invalid --timeout "${values.timeout}". Expected a positive number in ms.\n`);
    return 2;
  }

  let headers;
  try {
    headers = parseHeaders(values.header);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }

  const beforeSource = hasBeforeFile ? values.before : values['before-url'];
  const afterSource = hasAfterFile ? values.after : values['after-url'];

  try {
    const fetchOpts = { method: values.method, headers, timeoutMs };
    const [beforeTools, afterTools] = await Promise.all([
      hasBeforeFile ? loadToolsFromFile(values.before) : fetchToolsFromUrl(values['before-url'], fetchOpts),
      hasAfterFile ? loadToolsFromFile(values.after) : fetchToolsFromUrl(values['after-url'], fetchOpts),
    ]);

    const report = diffSchemas(beforeTools, afterTools, {
      beforeSource,
      afterSource,
      failOn,
    });

    process.stdout.write(`${formatReport(report, format)}\n`);
    return report.failed ? 1 : 0;
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }
}

run().then((code) => {
  process.exitCode = code;
});
