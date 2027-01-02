/**
 * Zero-dependency GraphQL operation parser, recursive variable redactor,
 * and Playwright `page.route` mock replay script exporter for repro-capsule v3.2.
 */

import { redactDeep } from './redactor.js';

const GQL_OP_RE = /\b(query|mutation|subscription)\s*([A-Za-z_][A-Za-z0-9_]*)?\s*(?:\(([^)]*)\))?\s*\{/i;

function isGraphqlEvent(ev) {
  if (!ev || ev.type !== 'network' || !ev.data) return false;
  const url = String(ev.data.url || '');
  const body = ev.data.requestBody;
  if (/graphql/i.test(url)) return true;
  if (body && typeof body === 'object' && !Array.isArray(body) && typeof body.query === 'string') {
    return true;
  }
  if (Array.isArray(body) && body.some((item) => item && typeof item.query === 'string')) {
    return true;
  }
  return false;
}

function parseVariableDefs(rawDefs) {
  if (!rawDefs || !rawDefs.trim()) return [];
  const vars = [];
  const re = /\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^=,\)]+)(?:\s*=\s*([^,\)]+))?/g;
  let m;
  while ((m = re.exec(rawDefs)) !== null) {
    vars.push({
      name: m[1],
      type: m[2].trim(),
      required: m[2].trim().endsWith('!'),
      defaultValue: m[3] ? m[3].trim() : null,
    });
  }
  return vars;
}

function extractRootFields(query) {
  const s = String(query || '').replace(/#[^\n]*/g, ' ');
  const openIdx = s.indexOf('{');
  if (openIdx === -1) return [];
  const fields = [];
  let depth = 0;
  let i = openIdx;

  while (i < s.length) {
    const ch = s[i];
    if (ch === '"') {
      i += 1;
      while (i < s.length && s[i] !== '"') {
        if (s[i] === '\\') i += 1;
        i += 1;
      }
      i += 1;
      continue;
    }
    if (ch === '{') {
      depth += 1;
      i += 1;
      continue;
    }
    if (ch === '}') {
      depth -= 1;
      if (depth === 0) break;
      i += 1;
      continue;
    }
    if (depth === 1 && /[A-Za-z_]/.test(ch)) {
      const rest = s.slice(i);
      const fm = rest.match(/^(?:([A-Za-z_][A-Za-z0-9_]*)\s*:\s*)?([A-Za-z_][A-Za-z0-9_]*)/);
      if (fm) {
        fields.push(fm[2]);
        i += fm[0].length;
        // Skip inline arguments `(...)` if present so we don't treat arg names as fields
        while (i < s.length && /\s/.test(s[i])) i += 1;
        if (s[i] === '(') {
          let pd = 1;
          i += 1;
          while (i < s.length && pd > 0) {
            if (s[i] === '(') pd += 1;
            else if (s[i] === ')') pd -= 1;
            else if (s[i] === '"') {
              i += 1;
              while (i < s.length && s[i] !== '"') {
                if (s[i] === '\\') i += 1;
                i += 1;
              }
            }
            i += 1;
          }
        }
        continue;
      }
    }
    i += 1;
  }

  return Array.from(new Set(fields));
}

/**
 * Parse a single GraphQL request payload (`{ query, operationName, variables }`).
 * Automatically redacts sensitive secrets/PII in `variables` when requested.
 * @param {object|string} payload
 * @param {{ redactVariables?: boolean, includePii?: boolean }} [options]
 */
export function parseGraphqlOperation(payload, options = {}) {
  const redactVars = options.redactVariables !== false;
  const includePii = Boolean(options.includePii);

  let obj = payload;
  if (typeof payload === 'string') {
    try {
      obj = JSON.parse(payload);
    } catch {
      obj = { query: payload };
    }
  }
  if (!obj || typeof obj !== 'object' || typeof obj.query !== 'string') {
    return null;
  }

  const query = obj.query.trim();
  if (!query) return null;

  const stripped = query.replace(/#[^\n]*/g, ' ').trim();
  const headerMatch = stripped.match(GQL_OP_RE);
  const type = headerMatch ? headerMatch[1].toLowerCase() : 'query';
  const parsedName = headerMatch && headerMatch[2] ? headerMatch[2] : null;
  const operationName = (typeof obj.operationName === 'string' && obj.operationName.trim())
    ? obj.operationName.trim()
    : parsedName;

  const variableDefinitions = headerMatch ? parseVariableDefs(headerMatch[3]) : [];
  const rootFields = extractRootFields(stripped);

  const rawVariables = obj.variables && typeof obj.variables === 'object' && !Array.isArray(obj.variables)
    ? obj.variables
    : (typeof obj.variables === 'string'
      ? (() => { try { return JSON.parse(obj.variables); } catch { return {}; } })()
      : {});

  let variables = rawVariables;
  let redactionCount = 0;
  let redactionRules = {};
  if (redactVars) {
    const res = redactDeep(rawVariables, { includePii });
    variables = res.value;
    redactionCount = res.count;
    redactionRules = res.rules;
  }

  return {
    type,
    operationName: operationName || 'AnonymousOperation',
    variableDefinitions,
    rootFields,
    variables,
    redactionCount,
    redactionRules,
    isBatched: false,
    queryPreview: query.length > 240 ? `${query.slice(0, 237)}...` : query,
  };
}

/**
 * Extract all GraphQL operations (including batched arrays) from a capsule's network events.
 * @param {object} capsule
 * @param {{ includePii?: boolean }} [options]
 */
export function extractGraphqlOperations(capsule, options = {}) {
  const events = Array.isArray(capsule?.events) ? capsule.events : [];
  const operations = [];

  for (const ev of events) {
    if (!isGraphqlEvent(ev)) continue;
    const d = ev.data || {};
    const body = d.requestBody;
    const list = Array.isArray(body) ? body : [body];
    const isBatched = Array.isArray(body);

    const resBody = d.responseBody;
    const resErrors = Array.isArray(resBody?.errors)
      ? resBody.errors.map((e) => e?.message || 'GraphQL error')
      : [];

    for (let i = 0; i < list.length; i += 1) {
      const parsed = parseGraphqlOperation(list[i], { redactVariables: true, includePii: options.includePii });
      if (!parsed) continue;
      const itemRes = isBatched && Array.isArray(resBody) ? resBody[i] : resBody;
      const itemErrors = Array.isArray(itemRes?.errors)
        ? itemRes.errors.map((e) => e?.message || 'GraphQL error')
        : resErrors;
      operations.push({
        seq: ev.seq,
        ts: ev.ts,
        url: d.url || '/graphql',
        status: Number(d.status || 0),
        durationMs: Math.round(Number(d.durationMs || 0)),
        ...parsed,
        isBatched,
        hasGraphqlErrors: itemErrors.length > 0,
        graphqlErrors: itemErrors,
      });
    }
  }

  return {
    count: operations.length,
    withErrors: operations.filter((o) => o.hasGraphqlErrors || o.status >= 400).length,
    redactedVariablesTotal: operations.reduce((s, o) => s + o.redactionCount, 0),
    byType: {
      query: operations.filter((o) => o.type === 'query').length,
      mutation: operations.filter((o) => o.type === 'mutation').length,
      subscription: operations.filter((o) => o.type === 'subscription').length,
    },
    operations,
  };
}

/**
 * Redact GraphQL variables inside a request payload string or object while preserving query structure.
 * @param {object|string} payload
 * @param {{ includePii?: boolean }} [options]
 */
export function redactGraphqlPayload(payload, options = {}) {
  const isString = typeof payload === 'string';
  let obj = payload;
  if (isString) {
    try {
      obj = JSON.parse(payload);
    } catch {
      return { value: payload, count: 0, rules: {} };
    }
  }
  if (!obj || typeof obj !== 'object') {
    return { value: payload, count: 0, rules: {} };
  }

  const processOne = (entry) => {
    if (!entry || typeof entry !== 'object') return { entry, count: 0, rules: {} };
    const clone = { ...entry };
    let count = 0;
    const rules = {};
    if (clone.variables !== undefined) {
      const r = redactDeep(clone.variables, { includePii: options.includePii !== false });
      clone.variables = r.value;
      count += r.count;
      Object.assign(rules, r.rules);
    }
    if (typeof clone.query === 'string') {
      const qr = redactDeep(clone.query, { includePii: options.includePii !== false });
      clone.query = qr.value;
      count += qr.count;
      for (const [k, v] of Object.entries(qr.rules)) {
        rules[k] = (rules[k] || 0) + v;
      }
    }
    return { entry: clone, count, rules };
  };

  if (Array.isArray(obj)) {
    let totalCount = 0;
    const mergedRules = {};
    const out = obj.map((item) => {
      const res = processOne(item);
      totalCount += res.count;
      for (const [k, v] of Object.entries(res.rules)) mergedRules[k] = (mergedRules[k] || 0) + v;
      return res.entry;
    });
    return { value: isString ? JSON.stringify(out) : out, count: totalCount, rules: mergedRules };
  }

  const res = processOne(obj);
  return {
    value: isString ? JSON.stringify(res.entry) : res.entry,
    count: res.count,
    rules: res.rules,
  };
}

function getPathname(rawUrl) {
  const s = String(rawUrl || '/');
  try {
    return new URL(s).pathname;
  } catch {
    const q = s.indexOf('?');
    return q >= 0 ? s.slice(0, q) : s;
  }
}

/**
 * Generate a standalone Playwright spec that mocks every captured HTTP response
 * deterministically via `page.route(...)`, replaying sequences in exact order
 * (ideal for reproducing double-submit races like 201 followed by 500 offline!).
 * @param {object} capsule
 * @param {{ baseUrl?: string }} [options]
 */
export function generatePlaywrightMockScript(capsule, options = {}) {
  const baseUrl = String(options.baseUrl || 'http://localhost:3000').replace(/\/+$/, '');
  const route = capsule?.environment?.route || '/';
  const events = Array.isArray(capsule?.events) ? capsule.events : [];
  const netEvents = events.filter((e) => e && e.type === 'network' && e.data);
  const domEvents = events.filter((e) => e && e.type === 'dom' && e.data);

  // Build ordered fixture queues grouped by "METHOD pathname"
  const routeQueues = {};
  for (const ev of netEvents) {
    const d = ev.data || {};
    const method = String(d.method || 'GET').toUpperCase();
    const pathname = getPathname(d.url);
    const key = `${method} ${pathname}`;
    if (!routeQueues[key]) routeQueues[key] = [];
    const safeHeaders = {};
    for (const [hk, hv] of Object.entries(d.responseHeaders || {})) {
      const lower = hk.toLowerCase();
      if (lower === 'content-length' || lower === 'content-encoding' || lower === 'transfer-encoding') continue;
      safeHeaders[hk] = hv;
    }
    if (!Object.keys(safeHeaders).some((k) => k.toLowerCase() === 'content-type')) {
      safeHeaders['content-type'] = typeof d.responseBody === 'string' ? 'text/plain; charset=utf-8' : 'application/json';
    }
    routeQueues[key].push({
      status: Number(d.status || 200),
      headers: safeHeaders,
      body: d.responseBody !== null && d.responseBody !== undefined
        ? (typeof d.responseBody === 'string' ? d.responseBody : JSON.stringify(d.responseBody))
        : '',
    });
  }

  const firstFailedNet = netEvents.find((e) => Number(e.data?.status || 0) >= 500 || e.data?.failed);
  const firstError = capsule?.summary?.primaryError;

  const lines = [
    `import { test, expect } from '@playwright/test';`,
    '',
    `// Deterministic offline mock replay generated by repro-capsule v3.2`,
    `// Capsule ID: ${capsule?.id || 'unknown'}`,
    `// SHA-256: ${capsule?.integrity?.sha256 || 'unverified'}`,
    `// Mocked HTTP calls: ${netEvents.length} across ${Object.keys(routeQueues).length} endpoint(s)`,
    `const MOCK_QUEUES = ${JSON.stringify(routeQueues, null, 2)};`,
    '',
    `test(${JSON.stringify(`mock-replay: ${capsule?.title || capsule?.id || 'capsule'}`)}, async ({ page }) => {`,
    `  const cursors = {};`,
    `  const failedResponses = [];`,
    `  const consoleErrors = [];`,
    '',
    `  page.on('console', (msg) => {`,
    `    if (msg.type() === 'error') consoleErrors.push(msg.text());`,
    `  });`,
    `  page.on('response', (res) => {`,
    `    if (res.status() >= 400) failedResponses.push({ status: res.status(), url: res.url() });`,
    `  });`,
    '',
    `  await page.route('**/*', async (route) => {`,
    `    const req = route.request();`,
    `    const pathname = new URL(req.url()).pathname;`,
    `    const key = \`\${req.method().toUpperCase()} \${pathname}\`;`,
    `    const queue = MOCK_QUEUES[key];`,
    `    if (!queue || queue.length === 0) {`,
    `      return route.continue();`,
    `    }`,
    `    const idx = cursors[key] ?? 0;`,
    `    const reply = queue[Math.min(idx, queue.length - 1)];`,
    `    cursors[key] = idx + 1;`,
    `    await route.fulfill({`,
    `      status: reply.status,`,
    `      headers: reply.headers,`,
    `      body: reply.body,`,
    `    });`,
    `  });`,
    '',
    `  await page.goto(${JSON.stringify(`${baseUrl}${route}`)});`,
  ];

  let prevTs = domEvents[0]?.ts ?? null;
  for (const ev of domEvents) {
    const d = ev.data || {};
    const selector = d.target || 'body';
    if (prevTs !== null && ev.ts - prevTs > 50 && ev.ts - prevTs <= 2_000) {
      lines.push(`  await page.waitForTimeout(${Math.round(ev.ts - prevTs)});`);
    }
    if (d.action === 'click') {
      lines.push(`  await page.locator(${JSON.stringify(selector)}).click();`);
    } else if (d.action === 'input') {
      const fillVal = typeof d.value === 'string' ? d.value : (d.masked ? 'REPLACE_ME' : '');
      lines.push(`  await page.locator(${JSON.stringify(selector)}).fill(${JSON.stringify(fillVal)});`);
    } else {
      lines.push(`  // DOM ${d.action || 'event'} on ${selector}`);
    }
    prevTs = ev.ts;
  }

  lines.push('');
  if (firstFailedNet) {
    lines.push(`  // Verify mocked failure status matches captured ${firstFailedNet.data?.method} ${firstFailedNet.data?.url}`);
    lines.push(`  expect(failedResponses.some((r) => r.status === ${Number(firstFailedNet.data?.status || 500)})).toBeTruthy();`);
  } else if (firstError) {
    lines.push(`  expect(consoleErrors.length).toBeGreaterThan(0);`);
  } else {
    lines.push(`  expect(failedResponses).toHaveLength(0);`);
  }
  lines.push(`});`);
  lines.push('');

  return lines.join('\n');
}
