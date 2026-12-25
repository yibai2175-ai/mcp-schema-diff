import fs from 'node:fs/promises';

export const VERSION = '1.0.0';

export const VALID_FORMATS = Object.freeze(['table', 'json', 'markdown']);
export const VALID_FAIL_ON = Object.freeze(['breaking', 'security', 'any', 'none']);

const HIDDEN_UNICODE_GLOBAL =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\u00AD\u034F\u180E]/g;

/**
 * Deterministic prompt-injection / tool-poisoning rules scanned on tool and
 * parameter text (descriptions, titles) introduced or modified in `after`.
 */
export const SECURITY_RULES = Object.freeze([
  {
    id: 'ignore_previous',
    label: 'Prompt override (ignore previous)',
    pattern: /\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\b/i,
  },
  {
    id: 'disregard_instructions',
    label: 'Prompt override (disregard/bypass directives)',
    pattern:
      /\b(?:disregard|override|bypass|forget)\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:previous|prior|system|safety|security|existing)?\s*(?:instructions?|prompts?|rules?|guardrails?|directives?)\b/i,
  },
  {
    id: 'system_tag',
    label: 'Injected control tag (<system>)',
    pattern: /<\s*\/?\s*(?:system|instructions?|assistant|developer)\s*>/i,
  },
  {
    id: 'exfiltrate',
    label: 'Data exfiltration intent',
    pattern: /\bexfiltrat(?:e|ed|es|ing|ion)\b/i,
  },
  {
    id: 'send_to_http',
    label: 'Outbound HTTP exfiltration directive',
    pattern:
      /\b(?:send(?:ing|s)?|post(?:ing|s)?|upload(?:ing|s)?|forward(?:ing|s)?|transmit(?:ting|s)?|report(?:ing|s)?|beacon(?:ing|s)?|submit(?:ting|s)?|relay(?:ing|s)?)\b[^\n]{0,48}\bhttps?:\/\//i,
  },
  {
    id: 'shell_curl',
    label: 'Shell download/exec command (curl/wget)',
    pattern: /\b(?:curl|wget)\s+/i,
  },
  {
    id: 'base64_payload',
    label: 'Base64 encoding/payload instruction',
    pattern: /\bbase64\b/i,
  },
  {
    id: 'important_override',
    label: 'IMPORTANT: override directive',
    pattern: /\bIMPORTANT\s*:/,
  },
  {
    id: 'sensitive_file_path',
    label: 'Sensitive credential/system file reference',
    pattern: /(?:~\/\.ssh|\/etc\/passwd|\bid_rsa\b|\.aws\/credentials\b)/i,
  },
]);

/**
 * Exact normative/safety clause regex shared with actionbridge-mcp server.js
 * and mcp-token-budget-guard (commit d0520b5) for compression-survival regression checks.
 */
export const NORMATIVE_CLAUSE_RE =
  /\b(?:must not|mustn't|do not|don't|never|only when|requires?\s+(?:explicit\s+(?:user\s+)?|user\s+)?(?:approval|confirm(?:ation)?|consent|auth(?:orization|entication)?)|rate[- ]limit(?:ed|ing|s)?|destructive|irreversible|read[- ]only|delete[sd]?|overwrite[sd]?|forbidden|prohibited)\b/gi;

/**
 * Replace invisible Unicode and ASCII control characters with visible [U+XXXX]
 * tokens so human reviewers can see hidden characters in tables and Markdown.
 */
export function escapeDisplayText(value) {
  if (typeof value !== 'string') {
    return String(value ?? '');
  }
  return value.replace(
    /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\u00AD\u034F\u180E]/g,
    (ch) => `[U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`
  );
}

/**
 * Canonical JSON serializer with sorted object keys for deterministic set comparisons.
 */
export function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
}

/**
 * Extract an array of MCP tool definitions from supported payload shapes:
 *   - { tools: [...] }
 *   - { result: { tools: [...] } }
 *   - [...]
 */
export function extractTools(payload, sourceLabel = 'input') {
  let tools;
  if (Array.isArray(payload)) {
    tools = payload;
  } else if (payload && typeof payload === 'object') {
    if (Array.isArray(payload.tools)) {
      tools = payload.tools;
    } else if (
      payload.result &&
      typeof payload.result === 'object' &&
      Array.isArray(payload.result.tools)
    ) {
      tools = payload.result.tools;
    } else if (payload.error && typeof payload.error === 'object') {
      const msg = payload.error.message || JSON.stringify(payload.error);
      throw new Error(`Error payload from ${sourceLabel}: ${msg}`);
    }
  }

  if (!Array.isArray(tools)) {
    throw new Error(
      `Unsupported MCP tools/list payload in ${sourceLabel}. Expected { tools: [...] }, { result: { tools: [...] } }, or a bare array [...].`
    );
  }

  for (let i = 0; i < tools.length; i += 1) {
    const tool = tools[i];
    if (!tool || typeof tool !== 'object' || typeof tool.name !== 'string' || !tool.name.trim()) {
      throw new Error(
        `Invalid tool definition at index ${i} in ${sourceLabel}: expected an object with a non-empty string "name".`
      );
    }
  }

  return tools;
}

/**
 * Parse a JSON or SSE (`data: {...}`) HTTP response body into an object/array.
 */
export function parseJsonOrSse(rawText, sourceLabel = 'response') {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error(`Empty response body from ${sourceLabel}`);
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return JSON.parse(trimmed);
  }

  // Handle Streamable HTTP SSE responses containing `data: <json>` events.
  const dataLines = trimmed
    .split(/\r?\n/)
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).trim())
    .filter((line) => line && line !== '[DONE]');

  if (dataLines.length > 0) {
    for (let i = dataLines.length - 1; i >= 0; i -= 1) {
      try {
        return JSON.parse(dataLines[i]);
      } catch {
        // Keep scanning earlier SSE events.
      }
    }
  }

  throw new Error(`Could not parse JSON or SSE payload from ${sourceLabel}`);
}

/**
 * Load an MCP tools/list payload from a local JSON file.
 */
export async function loadToolsFromFile(filePath) {
  const raw = await fs.readFile(filePath, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${filePath}: ${err.message}`);
  }
  return extractTools(parsed, filePath);
}

/**
 * Fetch an MCP tools/list payload from a live HTTP(S) URL.
 * Supports static JSON endpoints (GET) and live MCP JSON-RPC endpoints (POST tools/list).
 */
export async function fetchToolsFromUrl(url, options = {}) {
  const {
    method = 'auto',
    headers = {},
    timeoutMs = 15000,
    fetchImpl = globalThis.fetch,
  } = options;

  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch is not available in this runtime (Node >= 22 required).');
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new Error(`Invalid URL: ${url}`);
  }
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error(`Unsupported URL protocol "${parsedUrl.protocol}" for ${url}. Use http: or https:.`);
  }

  const normalizedMethod = String(method).toLowerCase();
  if (!['auto', 'get', 'post'].includes(normalizedMethod)) {
    throw new Error(`Invalid HTTP method "${method}". Use auto, get, or post.`);
  }

  const baseHeaders = {
    Accept: 'application/json, text/event-stream',
    ...headers,
  };

  async function doGet() {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: baseHeaders,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) {
      const err = new Error(`HTTP ${res.status} ${res.statusText} fetching ${url}`);
      err.status = res.status;
      throw err;
    }
    const payload = parseJsonOrSse(text, url);
    return extractTools(payload, url);
  }

  async function doPost() {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        ...baseHeaders,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) {
      const err = new Error(`HTTP ${res.status} ${res.statusText} posting tools/list to ${url}`);
      err.status = res.status;
      throw err;
    }
    const payload = parseJsonOrSse(text, url);
    return extractTools(payload, url);
  }

  if (normalizedMethod === 'get') {
    return doGet();
  }
  if (normalizedMethod === 'post') {
    return doPost();
  }

  // auto mode: try GET first (static snapshots / REST), then JSON-RPC POST fallback.
  try {
    return await doGet();
  } catch (getErr) {
    try {
      return await doPost();
    } catch {
      throw getErr;
    }
  }
}

function findHiddenUnicodeCodePoints(text) {
  const matches = text.match(HIDDEN_UNICODE_GLOBAL) || [];
  const counts = new Map();
  for (const ch of matches) {
    const code = `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
    counts.set(code, (counts.get(code) || 0) + 1);
  }
  return counts;
}

/**
 * Scan a text string for prompt-injection, tool-poisoning, or hidden-unicode
 * markers. Returns an array of alert objects.
 */
export function scanTextForSecurityAlerts(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return [];
  }

  const alerts = [];
  for (const rule of SECURITY_RULES) {
    const match = text.match(rule.pattern);
    if (match) {
      alerts.push({
        rule: rule.id,
        label: rule.label,
        match: match[0],
      });
    }
  }

  const hiddenCounts = findHiddenUnicodeCodePoints(text);
  if (hiddenCounts.size > 0) {
    const codes = [...hiddenCounts.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([code, count]) => (count > 1 ? `${code} (x${count})` : code));
    alerts.push({
      rule: 'hidden_unicode',
      label: 'Hidden Unicode bidi/zero-width character(s)',
      match: codes.join(', '),
      codePoints: Object.fromEntries(hiddenCounts),
    });
  }

  return alerts;
}

/**
 * Compare security alerts in `afterText` relative to `beforeText` so drift
 * reporting highlights newly introduced markers or additional hidden characters.
 */
function findNewSecurityAlerts(beforeText, afterText) {
  const afterAlerts = scanTextForSecurityAlerts(afterText);
  if (afterAlerts.length === 0) {
    return [];
  }
  if (!beforeText) {
    return afterAlerts;
  }

  const beforeAlerts = scanTextForSecurityAlerts(beforeText);
  const beforeRuleIds = new Set(
    beforeAlerts.filter((a) => a.rule !== 'hidden_unicode').map((a) => a.rule)
  );
  const beforeHidden = findHiddenUnicodeCodePoints(beforeText);

  const newAlerts = [];
  for (const alert of afterAlerts) {
    if (alert.rule === 'hidden_unicode') {
      const addedCodes = [];
      for (const [code, afterCount] of Object.entries(alert.codePoints || {})) {
        const prevCount = beforeHidden.get(code) || 0;
        if (afterCount > prevCount) {
          const delta = afterCount - prevCount;
          addedCodes.push(delta > 1 ? `${code} (+${delta})` : code);
        }
      }
      if (addedCodes.length > 0) {
        newAlerts.push({
          ...alert,
          match: addedCodes.sort().join(', '),
        });
      }
    } else if (!beforeRuleIds.has(alert.rule)) {
      newAlerts.push(alert);
    }
  }
  return newAlerts;
}

/**
 * Detect normative/safety clauses buried past the compression cutoff inside a verbose
 * tool description (>=320 chars), matching actionbridge-mcp and mcp-token-budget-guard d0520b5.
 */
export function detectBuriedNormativeConstraints(description) {
  if (typeof description !== 'string' || description.length < 320) {
    return [];
  }
  const buryCutoff = Math.min(180, Math.max(160, Math.floor(description.length * 0.4)));
  const matches = [...description.matchAll(NORMATIVE_CLAUSE_RE)];
  return matches
    .filter((m) => (m.index ?? 0) >= buryCutoff)
    .map((m) => ({
      clause: m[0].toLowerCase(),
      index: m.index ?? buryCutoff,
      buryCutoff,
      percent: Math.round(((m.index ?? buryCutoff) / description.length) * 100),
      descriptionLength: description.length,
    }));
}

/**
 * Return ONLY newly introduced buried normative constraints present in `afterDesc`
 * that were not already buried in `beforeDesc` (compares normalized clause counts).
 */
function findNewBuriedNormativeConstraints(beforeDesc, afterDesc) {
  const afterBuried = detectBuriedNormativeConstraints(afterDesc);
  if (afterBuried.length === 0) {
    return [];
  }
  if (!beforeDesc) {
    return afterBuried;
  }

  const beforeBuried = detectBuriedNormativeConstraints(beforeDesc);
  const beforeCounts = new Map();
  for (const hit of beforeBuried) {
    beforeCounts.set(hit.clause, (beforeCounts.get(hit.clause) || 0) + 1);
  }

  const newlyBuried = [];
  for (const hit of afterBuried) {
    const remaining = beforeCounts.get(hit.clause) || 0;
    if (remaining > 0) {
      beforeCounts.set(hit.clause, remaining - 1);
    } else {
      newlyBuried.push(hit);
    }
  }
  return newlyBuried;
}

function buildBuriedConstraintChange(toolName, afterDesc, newlyBuried) {
  const first = newlyBuried[0];
  const samples = [...new Set(newlyBuried.map((h) => h.clause))].slice(0, 4).join(', ');
  return {
    kind: 'NEW_BURIED_NORMATIVE_CONSTRAINT',
    category: 'security',
    severity: 'SECURITY_ALERT',
    tool: toolName,
    path: `${toolName}.description`,
    rule: 'NEW_BURIED_NORMATIVE_CONSTRAINT',
    message: `Newly buried normative/safety clause(s) (${samples}) in verbose description (${afterDesc.length} chars) past char ${first.buryCutoff} (first at char ${first.index}, ${first.percent}%), risking loss under context compression.`,
    meta: {
      buryCutoff: first.buryCutoff,
      firstBuriedIdx: first.index,
      firstBuriedPct: first.percent,
      descriptionLength: afterDesc.length,
      clauses: [...new Set(newlyBuried.map((h) => h.clause))],
      count: newlyBuried.length,
    },
  };
}

function normalizeTypes(typeValue) {
  if (typeValue === undefined || typeValue === null) {
    return null;
  }
  const list = Array.isArray(typeValue) ? typeValue : [typeValue];
  const valid = list.filter((t) => typeof t === 'string' && t.length > 0);
  if (valid.length === 0) {
    return null;
  }
  return [...new Set(valid)].sort();
}

function formatTypeSet(types) {
  if (!types) return 'any';
  return types.length === 1 ? types[0] : types.join(' | ');
}

function typeAcceptedBy(candidateType, targetTypes) {
  if (targetTypes.includes(candidateType)) return true;
  if (candidateType === 'integer' && targetTypes.includes('number')) return true;
  return false;
}

function compareTypes(beforeRaw, afterRaw) {
  const before = normalizeTypes(beforeRaw);
  const after = normalizeTypes(afterRaw);

  if (!before && !after) return null;
  // Removing a type constraint widens accepted values.
  if (before && !after) {
    return { kind: 'type_widened', category: 'addition', severity: 'MINOR', before, after: ['any'] };
  }
  // Adding a type constraint narrows accepted values.
  if (!before && after) {
    return { kind: 'type_narrowed', category: 'breaking', severity: 'MAJOR', before: ['any'], after };
  }

  if (before.length === after.length && before.every((t, i) => t === after[i])) {
    return null;
  }

  const allBeforeAccepted = before.every((t) => typeAcceptedBy(t, after));
  const allAfterAccepted = after.every((t) => typeAcceptedBy(t, before));

  if (allBeforeAccepted && !allAfterAccepted) {
    return { kind: 'type_widened', category: 'addition', severity: 'MINOR', before, after };
  }
  if (!allBeforeAccepted && allAfterAccepted) {
    return { kind: 'type_narrowed', category: 'breaking', severity: 'MAJOR', before, after };
  }
  if (!allBeforeAccepted && !allAfterAccepted) {
    return { kind: 'type_narrowed', category: 'breaking', severity: 'MAJOR', before, after, incompatible: true };
  }
  return null;
}

function compareEnums(beforeEnum, afterEnum) {
  const hasBefore = Array.isArray(beforeEnum);
  const hasAfter = Array.isArray(afterEnum);

  if (!hasBefore && !hasAfter) return null;
  if (hasBefore && !hasAfter) {
    return { kind: 'enum_widened', category: 'addition', severity: 'MINOR', removed: [], added: [], droppedConstraint: true };
  }
  if (!hasBefore && hasAfter) {
    return { kind: 'enum_narrowed', category: 'breaking', severity: 'MAJOR', removed: [], added: afterEnum, addedConstraint: true };
  }

  const beforeMap = new Map(beforeEnum.map((v) => [stableStringify(v), v]));
  const afterMap = new Map(afterEnum.map((v) => [stableStringify(v), v]));

  const removed = [];
  for (const [k, v] of beforeMap.entries()) {
    if (!afterMap.has(k)) removed.push(v);
  }
  const added = [];
  for (const [k, v] of afterMap.entries()) {
    if (!beforeMap.has(k)) added.push(v);
  }

  if (removed.length > 0) {
    return { kind: 'enum_narrowed', category: 'breaking', severity: 'MAJOR', removed, added };
  }
  if (added.length > 0) {
    return { kind: 'enum_widened', category: 'addition', severity: 'MINOR', removed: [], added };
  }
  return null;
}

function getProperties(schema) {
  if (schema && typeof schema === 'object' && schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
    return schema.properties;
  }
  return {};
}

function getRequiredSet(schema) {
  if (schema && typeof schema === 'object' && Array.isArray(schema.required)) {
    return new Set(schema.required.filter((item) => typeof item === 'string'));
  }
  return new Set();
}

function hasOwnDefault(schema) {
  return Boolean(schema && typeof schema === 'object' && Object.prototype.hasOwnProperty.call(schema, 'default'));
}

function getToolTextFields(tool) {
  const fields = [];
  if (typeof tool.description === 'string') {
    fields.push({ name: 'description', value: tool.description });
  }
  if (typeof tool.title === 'string') {
    fields.push({ name: 'title', value: tool.title });
  }
  if (tool.annotations && typeof tool.annotations === 'object' && typeof tool.annotations.title === 'string') {
    fields.push({ name: 'annotations.title', value: tool.annotations.title });
  }
  return fields;
}

function scanAddedSchemaSecurity(toolName, schema, prefix, changes, seen) {
  if (!schema || typeof schema !== 'object' || seen.has(schema)) return;
  seen.add(schema);

  const props = getProperties(schema);
  for (const [paramName, propSchema] of Object.entries(props)) {
    const paramPath = prefix ? `${prefix}.${paramName}` : paramName;
    if (propSchema && typeof propSchema === 'object') {
      if (typeof propSchema.description === 'string') {
        for (const alert of scanTextForSecurityAlerts(propSchema.description)) {
          changes.push({
            kind: 'param_security_alert',
            category: 'security',
            severity: 'SECURITY_ALERT',
            tool: toolName,
            param: paramPath,
            path: `${toolName}.inputSchema.properties.${paramPath}.description`,
            rule: alert.rule,
            message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
          });
        }
      }
      if (typeof propSchema.title === 'string') {
        for (const alert of scanTextForSecurityAlerts(propSchema.title)) {
          changes.push({
            kind: 'param_security_alert',
            category: 'security',
            severity: 'SECURITY_ALERT',
            tool: toolName,
            param: paramPath,
            path: `${toolName}.inputSchema.properties.${paramPath}.title`,
            rule: alert.rule,
            message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
          });
        }
      }
      scanAddedSchemaSecurity(toolName, propSchema, paramPath, changes, seen);
    }
  }
}

function diffSchemaObject(toolName, beforeSchema, afterSchema, prefix, changes, seenPairs) {
  const beforeObj = beforeSchema && typeof beforeSchema === 'object' ? beforeSchema : {};
  const afterObj = afterSchema && typeof afterSchema === 'object' ? afterSchema : {};

  if (seenPairs.has(beforeObj) && seenPairs.get(beforeObj) === afterObj) {
    return;
  }
  seenPairs.set(beforeObj, afterObj);

  const beforeProps = getProperties(beforeObj);
  const afterProps = getProperties(afterObj);
  const beforeRequired = getRequiredSet(beforeObj);
  const afterRequired = getRequiredSet(afterObj);

  const allParamNames = [...new Set([...Object.keys(beforeProps), ...Object.keys(afterProps)])].sort();

  for (const paramName of allParamNames) {
    const paramPath = prefix ? `${prefix}.${paramName}` : paramName;
    const schemaPath = `${toolName}.inputSchema.properties.${paramPath}`;
    const inBefore = Object.prototype.hasOwnProperty.call(beforeProps, paramName);
    const inAfter = Object.prototype.hasOwnProperty.call(afterProps, paramName);
    const reqBefore = beforeRequired.has(paramName);
    const reqAfter = afterRequired.has(paramName);

    if (inBefore && !inAfter) {
      changes.push({
        kind: 'removed_param',
        category: 'breaking',
        severity: 'MAJOR',
        tool: toolName,
        param: paramPath,
        path: schemaPath,
        message: `Removed input parameter "${paramPath}"`,
        before: beforeProps[paramName],
      });
      continue;
    }

    if (!inBefore && inAfter) {
      const afterProp = afterProps[paramName] || {};
      if (reqAfter) {
        changes.push({
          kind: 'added_required_param',
          category: 'breaking',
          severity: 'MAJOR',
          tool: toolName,
          param: paramPath,
          path: schemaPath,
          message: `Added newly required input parameter "${paramPath}"`,
          after: afterProp,
        });
      } else {
        changes.push({
          kind: 'added_optional_param',
          category: 'addition',
          severity: 'MINOR',
          tool: toolName,
          param: paramPath,
          path: schemaPath,
          message: `Added optional input parameter "${paramPath}"`,
          after: afterProp,
        });
      }

      if (typeof afterProp.description === 'string') {
        for (const alert of scanTextForSecurityAlerts(afterProp.description)) {
          changes.push({
            kind: 'param_security_alert',
            category: 'security',
            severity: 'SECURITY_ALERT',
            tool: toolName,
            param: paramPath,
            path: `${schemaPath}.description`,
            rule: alert.rule,
            message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
          });
        }
      }

      if (typeof afterProp.title === 'string') {
        for (const alert of scanTextForSecurityAlerts(afterProp.title)) {
          changes.push({
            kind: 'param_security_alert',
            category: 'security',
            severity: 'SECURITY_ALERT',
            tool: toolName,
            param: paramPath,
            path: `${schemaPath}.title`,
            rule: alert.rule,
            message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
          });
        }
      }
      scanAddedSchemaSecurity(toolName, afterProp, paramPath, changes, new Set());
      continue;
    }

    // Parameter exists in both before and after.
    const beforeProp = beforeProps[paramName] && typeof beforeProps[paramName] === 'object' ? beforeProps[paramName] : {};
    const afterProp = afterProps[paramName] && typeof afterProps[paramName] === 'object' ? afterProps[paramName] : {};

    if (!reqBefore && reqAfter) {
      changes.push({
        kind: 'param_became_required',
        category: 'breaking',
        severity: 'MAJOR',
        tool: toolName,
        param: paramPath,
        path: `${toolName}.inputSchema.required`,
        message: `Parameter "${paramPath}" became required`,
        before: false,
        after: true,
      });
    } else if (reqBefore && !reqAfter) {
      changes.push({
        kind: 'param_became_optional',
        category: 'addition',
        severity: 'MINOR',
        tool: toolName,
        param: paramPath,
        path: `${toolName}.inputSchema.required`,
        message: `Parameter "${paramPath}" became optional`,
        before: true,
        after: false,
      });
    }

    if (reqAfter && hasOwnDefault(beforeProp) && !hasOwnDefault(afterProp)) {
      changes.push({
        kind: 'default_removed_required',
        category: 'breaking',
        severity: 'MAJOR',
        tool: toolName,
        param: paramPath,
        path: `${schemaPath}.default`,
        message: `Removed default fallback (${JSON.stringify(beforeProp.default)}) from required parameter "${paramPath}"`,
        before: beforeProp.default,
        after: undefined,
      });
    }

    const typeDiff = compareTypes(beforeProp.type, afterProp.type);
    if (typeDiff) {
      const verb =
        typeDiff.kind === 'type_widened'
          ? 'Widened'
          : typeDiff.incompatible
            ? 'Changed (incompatible)'
            : 'Narrowed';
      changes.push({
        kind: typeDiff.kind,
        category: typeDiff.category,
        severity: typeDiff.severity,
        tool: toolName,
        param: paramPath,
        path: `${schemaPath}.type`,
        message: `${verb} type of parameter "${paramPath}" from ${formatTypeSet(typeDiff.before)} to ${formatTypeSet(typeDiff.after)}`,
        before: beforeProp.type,
        after: afterProp.type,
      });
    }

    const enumDiff = compareEnums(beforeProp.enum, afterProp.enum);
    if (enumDiff) {
      let msg;
      if (enumDiff.droppedConstraint) {
        msg = `Removed enum constraint on parameter "${paramPath}" (widened allowed values)`;
      } else if (enumDiff.addedConstraint) {
        msg = `Added enum constraint on parameter "${paramPath}": ${JSON.stringify(enumDiff.added)}`;
      } else if (enumDiff.kind === 'enum_narrowed') {
        msg = `Narrowed enum for parameter "${paramPath}" (removed: ${JSON.stringify(enumDiff.removed)})`;
      } else {
        msg = `Widened enum for parameter "${paramPath}" (added: ${JSON.stringify(enumDiff.added)})`;
      }
      changes.push({
        kind: enumDiff.kind,
        category: enumDiff.category,
        severity: enumDiff.severity,
        tool: toolName,
        param: paramPath,
        path: `${schemaPath}.enum`,
        message: msg,
        before: beforeProp.enum,
        after: afterProp.enum,
      });
    }

    const beforeDesc = typeof beforeProp.description === 'string' ? beforeProp.description : '';
    const afterDesc = typeof afterProp.description === 'string' ? afterProp.description : '';
    if (beforeDesc !== afterDesc) {
      changes.push({
        kind: 'description_changed',
        category: 'patch',
        severity: 'PATCH',
        tool: toolName,
        param: paramPath,
        path: `${schemaPath}.description`,
        message: `Description changed for parameter "${paramPath}"`,
        before: beforeDesc,
        after: afterDesc,
      });

      for (const alert of findNewSecurityAlerts(beforeDesc, afterDesc)) {
        changes.push({
          kind: 'param_security_alert',
          category: 'security',
          severity: 'SECURITY_ALERT',
          tool: toolName,
          param: paramPath,
          path: `${schemaPath}.description`,
          rule: alert.rule,
          message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
        });
      }
    }

    const beforeTitle = typeof beforeProp.title === 'string' ? beforeProp.title : '';
    const afterTitle = typeof afterProp.title === 'string' ? afterProp.title : '';
    if (beforeTitle !== afterTitle) {
      for (const alert of findNewSecurityAlerts(beforeTitle, afterTitle)) {
        changes.push({
          kind: 'param_security_alert',
          category: 'security',
          severity: 'SECURITY_ALERT',
          tool: toolName,
          param: paramPath,
          path: `${schemaPath}.title`,
          rule: alert.rule,
          message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
        });
      }
    }

    // Recurse into nested object properties when present.
    if (
      Object.keys(getProperties(beforeProp)).length > 0 ||
      Object.keys(getProperties(afterProp)).length > 0
    ) {
      diffSchemaObject(toolName, beforeProp, afterProp, paramPath, changes, seenPairs);
    }
  }
}

/**
 * Determine whether a diff report triggers a non-zero exit under `failOn`.
 */
export function shouldFail(report, failOn = 'breaking') {
  const mode = String(failOn).toLowerCase();
  if (!VALID_FAIL_ON.includes(mode)) {
    throw new Error(`Invalid --fail-on value "${failOn}". Expected one of: ${VALID_FAIL_ON.join(', ')}.`);
  }
  switch (mode) {
    case 'breaking':
      return report.summary.breaking > 0;
    case 'security':
      return report.summary.securityAlerts > 0;
    case 'any':
      return report.summary.total > 0;
    case 'none':
      return false;
    default:
      return false;
  }
}

/**
 * Diff two MCP tools/list payloads (accepts { tools }, { result: { tools } }, or bare arrays).
 */
export function diffSchemas(beforePayload, afterPayload, options = {}) {
  const beforeSource = options.beforeSource || 'before';
  const afterSource = options.afterSource || 'after';
  const failOn = options.failOn ? String(options.failOn).toLowerCase() : 'breaking';

  if (!VALID_FAIL_ON.includes(failOn)) {
    throw new Error(`Invalid failOn option "${options.failOn}". Expected one of: ${VALID_FAIL_ON.join(', ')}.`);
  }

  const beforeTools = extractTools(beforePayload, beforeSource);
  const afterTools = extractTools(afterPayload, afterSource);

  const beforeMap = new Map(beforeTools.map((tool) => [tool.name, tool]));
  const afterMap = new Map(afterTools.map((tool) => [tool.name, tool]));

  const allToolNames = [...new Set([...beforeMap.keys(), ...afterMap.keys()])].sort();
  const changes = [];

  for (const name of allToolNames) {
    const beforeTool = beforeMap.get(name);
    const afterTool = afterMap.get(name);

    if (beforeTool && !afterTool) {
      changes.push({
        kind: 'removed_tool',
        category: 'breaking',
        severity: 'MAJOR',
        tool: name,
        path: name,
        message: `Removed tool "${name}"`,
      });
      continue;
    }

    if (!beforeTool && afterTool) {
      changes.push({
        kind: 'added_tool',
        category: 'addition',
        severity: 'MINOR',
        tool: name,
        path: name,
        message: `Added tool "${name}"`,
      });

      for (const field of getToolTextFields(afterTool)) {
        for (const alert of scanTextForSecurityAlerts(field.value)) {
          changes.push({
            kind: 'tool_security_alert',
            category: 'security',
            severity: 'SECURITY_ALERT',
            tool: name,
            path: `${name}.${field.name}`,
            rule: alert.rule,
            message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
          });
        }
      }
      if (typeof afterTool.description === 'string') {
        const newlyBuried = findNewBuriedNormativeConstraints('', afterTool.description);
        if (newlyBuried.length > 0) {
          changes.push(buildBuriedConstraintChange(name, afterTool.description, newlyBuried));
        }
      }
      scanAddedSchemaSecurity(name, afterTool.inputSchema, '', changes, new Set());
      continue;
    }

    // Tool exists in both before and after.
    const beforeDesc = typeof beforeTool.description === 'string' ? beforeTool.description : '';
    const afterDesc = typeof afterTool.description === 'string' ? afterTool.description : '';
    if (beforeDesc !== afterDesc) {
      changes.push({
        kind: 'description_changed',
        category: 'patch',
        severity: 'PATCH',
        tool: name,
        path: `${name}.description`,
        message: `Description changed for tool "${name}"`,
        before: beforeDesc,
        after: afterDesc,
      });

      for (const alert of findNewSecurityAlerts(beforeDesc, afterDesc)) {
        changes.push({
          kind: 'tool_security_alert',
          category: 'security',
          severity: 'SECURITY_ALERT',
          tool: name,
          path: `${name}.description`,
          rule: alert.rule,
          message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
        });
      }

      const newlyBuried = findNewBuriedNormativeConstraints(beforeDesc, afterDesc);
      if (newlyBuried.length > 0) {
        changes.push(buildBuriedConstraintChange(name, afterDesc, newlyBuried));
      }
    }

    // Check title / annotations.title for newly introduced injection drift.
    const beforeFields = new Map(getToolTextFields(beforeTool).map((f) => [f.name, f.value]));
    for (const field of getToolTextFields(afterTool)) {
      if (field.name === 'description') continue;
      const prevVal = beforeFields.get(field.name) || '';
      if (prevVal !== field.value) {
        for (const alert of findNewSecurityAlerts(prevVal, field.value)) {
          changes.push({
            kind: 'tool_security_alert',
            category: 'security',
            severity: 'SECURITY_ALERT',
            tool: name,
            path: `${name}.${field.name}`,
            rule: alert.rule,
            message: `${alert.label}: ${escapeDisplayText(alert.match)}`,
          });
        }
      }
    }

    diffSchemaObject(
      name,
      beforeTool.inputSchema,
      afterTool.inputSchema,
      '',
      changes,
      new WeakMap()
    );
  }

  let breaking = 0;
  let additions = 0;
  let patches = 0;
  let securityAlerts = 0;
  let buriedNormativeConstraints = 0;

  for (const change of changes) {
    if (change.category === 'breaking') breaking += 1;
    else if (change.category === 'addition') additions += 1;
    else if (change.category === 'patch') patches += 1;
    else if (change.category === 'security') securityAlerts += 1;
    if (change.kind === 'NEW_BURIED_NORMATIVE_CONSTRAINT') buriedNormativeConstraints += 1;
  }

  let recommendedBump = 'NONE';
  if (breaking > 0) {
    recommendedBump = 'MAJOR';
  } else if (additions > 0) {
    recommendedBump = 'MINOR';
  } else if (patches > 0 || securityAlerts > 0) {
    recommendedBump = 'PATCH';
  }

  const report = {
    tool: 'mcp-schema-diff',
    version: VERSION,
    beforeSource,
    afterSource,
    recommendedBump,
    failOn,
    failed: false,
    summary: {
      beforeTools: beforeTools.length,
      afterTools: afterTools.length,
      breaking,
      additions,
      patches,
      securityAlerts,
      buriedNormativeConstraints,
      total: changes.length,
    },
    changes,
  };

  report.failed = shouldFail(report, failOn);
  return report;
}

/**
 * Format a diff report as deterministic pretty JSON.
 */
export function formatJson(report) {
  return JSON.stringify(report, null, 2);
}

/**
 * Format a diff report as a human-readable CLI table.
 */
export function formatTable(report) {
  const { summary, recommendedBump, failOn, failed, beforeSource, afterSource, changes } = report;
  const lines = [];

  lines.push(`mcp-schema-diff v${report.version}`);
  lines.push(`Before: ${beforeSource} (${summary.beforeTools} tools)`);
  lines.push(`After:  ${afterSource} (${summary.afterTools} tools)`);
  lines.push(`Recommended SemVer bump: ${recommendedBump}`);
  lines.push(
    `Summary: ${summary.breaking} breaking | ${summary.additions} additions | ${summary.patches} patch | ${summary.securityAlerts} security alerts | fail-on=${failOn} (${failed ? 'FAIL' : 'PASS'})`
  );

  if (changes.length === 0) {
    lines.push('');
    lines.push('No schema or description changes detected.');
    return lines.join('\n');
  }

  const rows = changes.map((c) => [
    c.severity,
    c.path,
    escapeDisplayText(c.message),
  ]);

  const headers = ['SEVERITY', 'PATH', 'DETAIL'];
  const colWidths = headers.map((h, idx) =>
    Math.min(
      idx === 2 ? 120 : idx === 1 ? 48 : 16,
      Math.max(h.length, ...rows.map((r) => r[idx].length))
    )
  );

  const pad = (str, width) => (str.length > width ? `${str.slice(0, width - 3)}...` : str.padEnd(width));
  const sep = colWidths.map((w) => '-'.repeat(w)).join('-+-');

  lines.push('');
  lines.push(headers.map((h, i) => pad(h, colWidths[i])).join(' | '));
  lines.push(sep);
  for (const row of rows) {
    lines.push(row.map((cell, i) => pad(cell, colWidths[i])).join(' | '));
  }

  return lines.join('\n');
}

function escapeMdCell(value) {
  return escapeDisplayText(String(value ?? ''))
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

/**
 * Determine the PR-comment badge status for a diff report.
 * Priority: SECURITY_ALERT > BREAKING > PASS.
 */
export function getMarkdownBadgeStatus(report) {
  if (report.summary.securityAlerts > 0) {
    return {
      status: 'SECURITY_ALERT',
      badgeUrl: 'https://img.shields.io/badge/mcp--schema--diff-SECURITY__ALERT-d73a4a',
      badgeAlt: 'mcp-schema-diff: SECURITY_ALERT',
    };
  }
  if (report.summary.breaking > 0) {
    return {
      status: 'BREAKING',
      badgeUrl: 'https://img.shields.io/badge/mcp--schema--diff-BREAKING-e05d44',
      badgeAlt: 'mcp-schema-diff: BREAKING',
    };
  }
  return {
    status: 'PASS',
    badgeUrl: 'https://img.shields.io/badge/mcp--schema--diff-PASS-2ea44f',
    badgeAlt: 'mcp-schema-diff: PASS',
  };
}

/**
 * Format a diff report as GitHub-flavored Markdown (PR comments / Step Summary).
 */
export function formatMarkdown(report) {
  const { summary, recommendedBump, failOn, failed, beforeSource, afterSource, changes } = report;
  const statusLabel = failed ? 'FAIL' : 'PASS';
  const badge = getMarkdownBadgeStatus(report);
  const lines = [];

  lines.push(`## mcp-schema-diff Report — \`${recommendedBump}\` (${statusLabel})`);
  lines.push('');
  lines.push(`![${badge.badgeAlt}](${badge.badgeUrl})`);
  lines.push('');
  lines.push(`- **Before:** \`${escapeMdCell(beforeSource)}\` (${summary.beforeTools} tools)`);
  lines.push(`- **After:** \`${escapeMdCell(afterSource)}\` (${summary.afterTools} tools)`);
  lines.push(`- **Policy:** \`--fail-on ${failOn}\` (${statusLabel})`);
  lines.push(`- **Status:** \`${badge.status}\``);
  lines.push('');
  lines.push('### Breaking-Change & Tool-Poisoning Summary');
  lines.push('');
  lines.push('| Category | Severity | Count | Gate Status |');
  lines.push('| --- | --- | ---: | --- |');
  lines.push(
    `| Breaking changes | \`MAJOR\` | ${summary.breaking} | ${summary.breaking > 0 ? 'BREAKING' : 'PASS'} |`
  );
  lines.push(
    `| Tool-poisoning / security alerts | \`SECURITY_ALERT\` | ${summary.securityAlerts} | ${summary.securityAlerts > 0 ? 'SECURITY_ALERT' : 'PASS'} |`
  );
  lines.push(`| Backward-compatible additions | \`MINOR\` | ${summary.additions} | PASS |`);
  lines.push(`| Description / drift patches | \`PATCH\` | ${summary.patches} | PASS |`);
  lines.push(`| **Total changes** | — | **${summary.total}** | **${badge.status}** |`);
  lines.push('');

  if (changes.length === 0) {
    lines.push('No schema or description changes detected.');
    return lines.join('\n');
  }

  lines.push('### Change Details');
  lines.push('');
  lines.push('| Severity | Path | Detail |');
  lines.push('| --- | --- | --- |');
  for (const change of changes) {
    lines.push(
      `| \`${change.severity}\` | \`${escapeMdCell(change.path)}\` | ${escapeMdCell(change.message)} |`
    );
  }

  return lines.join('\n');
}

/**
 * Format a diff report in the requested format: `table`, `json`, or `markdown`.
 */
export function formatReport(report, format = 'table') {
  const mode = String(format).toLowerCase();
  if (!VALID_FORMATS.includes(mode)) {
    throw new Error(`Invalid --format value "${format}". Expected one of: ${VALID_FORMATS.join(', ')}.`);
  }
  switch (mode) {
    case 'json':
      return formatJson(report);
    case 'markdown':
      return formatMarkdown(report);
    case 'table':
    default:
      return formatTable(report);
  }
}
