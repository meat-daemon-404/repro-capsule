/**
 * Forensic replay summary, runnable reproduction script generators
 * (Markdown ticket, Playwright spec, curl script), and minimal stdio
 * JSON-RPC 2.0 MCP server handlers.
 */

import readline from 'node:readline';
import { verifyCapsule } from './capsule.js';
import { generateFetchScript } from './curl_fetch.js';
import { exportOpenApiStub, exportPostmanCollection } from './api_export.js';
import { extractGraphqlOperations, generatePlaywrightMockScript } from './graphql_mock.js';

function formatRelMs(ms) {
  const sec = (Number(ms || 0) / 1000).toFixed(2);
  return `${sec}s`;
}

function shellEscapeSingle(value) {
  return `'${String(value).replaceAll("'", "'\\''")}'`;
}

function jsString(value) {
  return JSON.stringify(String(value));
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]);
}

/**
 * Compute HTTP request timing percentiles and status counts for a capsule.
 * @param {object} capsule
 */
export function computeLatencyStats(capsule) {
  const netEvents = (Array.isArray(capsule?.events) ? capsule.events : [])
    .filter((e) => e && e.type === 'network');

  const durations = netEvents
    .map((e) => Number(e.data?.durationMs || 0))
    .filter((n) => Number.isFinite(n) && n >= 0)
    .sort((a, b) => a - b);

  const waits = netEvents
    .map((e) => Number(e.data?.timings?.wait))
    .filter((n) => Number.isFinite(n) && n >= 0);

  let ok2xx = 0;
  let redirect3xx = 0;
  let client4xx = 0;
  let server5xx = 0;
  let networkErr = 0;

  for (const e of netEvents) {
    const st = Number(e.data?.status || 0);
    if (st >= 200 && st < 300) ok2xx += 1;
    else if (st >= 300 && st < 400) redirect3xx += 1;
    else if (st >= 400 && st < 500) client4xx += 1;
    else if (st >= 500) server5xx += 1;
    else networkErr += 1;
  }

  const totalMs = durations.reduce((acc, d) => acc + d, 0);
  const avgWaitMs = waits.length > 0 ? Math.round(waits.reduce((a, b) => a + b, 0) / waits.length) : 0;

  return {
    count: netEvents.length,
    ok2xx,
    redirect3xx,
    client4xx,
    server5xx,
    networkErr,
    minMs: durations.length > 0 ? Math.round(durations[0]) : 0,
    avgMs: durations.length > 0 ? Math.round(totalMs / durations.length) : 0,
    p50Ms: percentile(durations, 50),
    p95Ms: percentile(durations, 95),
    maxMs: durations.length > 0 ? Math.round(durations[durations.length - 1]) : 0,
    avgWaitMs,
    requests: netEvents.map((e) => ({
      seq: e.seq,
      method: e.data?.method || 'GET',
      url: e.data?.url || '/',
      status: Number(e.data?.status || 0),
      durationMs: Math.round(Number(e.data?.durationMs || 0)),
      dnsMs: Math.round(Number(e.data?.timings?.dns || 0)),
      connectMs: Math.round(Number(e.data?.timings?.connect || 0)),
      waitMs: Math.round(Number(e.data?.timings?.wait || 0)),
      receiveMs: Math.round(Number(e.data?.timings?.receive || 0)),
    })),
  };
}

function summarizeCapsule(capsule) {
  const verification = verifyCapsule(capsule);
  const latency = computeLatencyStats(capsule);
  const failedNetwork = capsule.events
    .filter((e) => e.type === 'network' && (Number(e.data?.status || 0) >= 400 || e.data?.failed))
    .map((e) => ({
      seq: e.seq,
      ts: e.ts,
      offsetMs: capsule.summary?.startTs != null ? e.ts - capsule.summary.startTs : 0,
      method: e.data?.method || 'GET',
      url: e.data?.url || '/',
      status: e.data?.status || 0,
      statusText: e.data?.statusText || '',
      durationMs: e.data?.durationMs || 0,
      requestId: e.data?.responseHeaders?.['x-request-id'] || e.data?.responseBody?.requestId || null,
    }));

  const slowestNetwork = [...capsule.events]
    .filter((e) => e.type === 'network')
    .sort((a, b) => Number(b.data?.durationMs || 0) - Number(a.data?.durationMs || 0))
    .slice(0, 5)
    .map((e) => ({
      seq: e.seq,
      method: e.data?.method || 'GET',
      url: e.data?.url || '/',
      status: e.data?.status || 0,
      durationMs: e.data?.durationMs || 0,
    }));

  return {
    id: capsule.id,
    title: capsule.title,
    description: capsule.description,
    format: capsule.format,
    createdAt: capsule.createdAt,
    windowMs: capsule.windowMs,
    environment: capsule.environment,
    git: {
      branch: capsule.git?.branch || 'unknown',
      commit: capsule.git?.commit || '',
      dirty: Boolean(capsule.git?.dirty),
      modifiedFiles: capsule.git?.modifiedFiles || [],
      diffSummary: capsule.git?.diffSummary || '',
    },
    integrity: {
      valid: verification.valid,
      sha256: capsule.integrity?.sha256,
      canonicalBytes: capsule.integrity?.canonicalBytes,
      eventCount: capsule.integrity?.eventCount,
    },
    redaction: capsule.redaction || { count: 0, rules: {} },
    summary: capsule.summary,
    latency,
    failedNetwork,
    slowestNetwork,
  };
}

/**
 * Generate a runnable shell script of `curl` commands for mutating/failing requests.
 */
export function generateCurlScript(capsule, options = {}) {
  const baseUrl = options.baseUrl || `http://localhost:3000`;
  const startTs = capsule.summary?.startTs ?? 0;
  const targets = capsule.events.filter(
    (e) => e.type === 'network' && (Number(e.data?.status || 0) >= 400 || e.data?.failed || e.data?.method === 'POST')
  );

  const lines = [
    '#!/usr/bin/env bash',
    `# repro-capsule curl repro for: ${capsule.title} (${capsule.id})`,
    `# SHA-256: ${capsule.integrity?.sha256 || 'unverified'}`,
    'set -euo pipefail',
    `BASE_URL="\${BASE_URL:-${baseUrl}}"`,
    '',
  ];

  if (targets.length === 0) {
    lines.push('# No failed or mutating HTTP requests captured in this capsule.');
    return lines.join('\n');
  }

  for (const ev of targets) {
    const d = ev.data || {};
    const method = (d.method || 'GET').toUpperCase();
    const url = d.url?.startsWith('http') ? d.url : `\${BASE_URL}${d.url || '/'}`;
    const offset = formatRelMs(ev.ts - startTs);
    lines.push(`# [T+${offset}] Expected captured status: ${d.status || 'ERR'} (${d.durationMs || 0}ms)`);
    const parts = [`curl -i -sS -X ${method} "${url}"`];
    const headers = d.requestHeaders || {};
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === 'content-length' || k.toLowerCase() === 'host') continue;
      parts.push(`  -H ${shellEscapeSingle(`${k}: ${v}`)}`);
    }
    if (d.requestBody !== null && d.requestBody !== undefined) {
      const bodyStr = typeof d.requestBody === 'string'
        ? d.requestBody
        : JSON.stringify(d.requestBody);
      parts.push(`  --data-raw ${shellEscapeSingle(bodyStr)}`);
    }
    lines.push(parts.join(' \\\n'));
    lines.push('');
  }

  return lines.join('\n').trimEnd() + '\n';
}

/**
 * Generate a runnable Playwright spec reproducing the captured DOM flow.
 */
export function generatePlaywrightScript(capsule, options = {}) {
  const baseUrl = options.baseUrl || 'http://localhost:3000';
  const route = capsule.environment?.route || '/';
  const domEvents = capsule.events.filter((e) => e.type === 'dom');
  const firstFailedNet = capsule.events.find(
    (e) => e.type === 'network' && (Number(e.data?.status || 0) >= 500 || e.data?.failed)
  );
  const firstError = capsule.summary?.primaryError;
  const latency = computeLatencyStats(capsule);

  const lines = [
    `import { test, expect } from '@playwright/test';`,
    '',
    `// Auto-generated by repro-capsule from ${capsule.id}`,
    `// SHA-256: ${capsule.integrity?.sha256 || 'unverified'}`,
    `// Network latency summary: count=${latency.count} p50=${latency.p50Ms}ms p95=${latency.p95Ms}ms max=${latency.maxMs}ms (4xx=${latency.client4xx}, 5xx=${latency.server5xx})`,
    `test(${jsString(`repro: ${capsule.title}`)}, async ({ page }) => {`,
    `  const consoleErrors = [];`,
    `  const failedResponses = [];`,
    `  page.on('console', (msg) => {`,
    `    if (msg.type() === 'error') consoleErrors.push(msg.text());`,
    `  });`,
    `  page.on('response', (res) => {`,
    `    if (res.status() >= 400) failedResponses.push({ status: res.status(), url: res.url() });`,
    `  });`,
    '',
    `  await page.goto(${jsString(`${baseUrl}${route}`)});`,
  ];

  let prevTs = domEvents[0]?.ts ?? null;
  for (const ev of domEvents) {
    const d = ev.data || {};
    const selector = d.target || 'body';
    if (prevTs !== null && ev.ts - prevTs > 50 && ev.ts - prevTs <= 2_000) {
      lines.push(`  await page.waitForTimeout(${Math.round(ev.ts - prevTs)});`);
    }
    if (d.action === 'click') {
      lines.push(`  await page.locator(${jsString(selector)}).click();`);
    } else if (d.action === 'input') {
      const fillVal = typeof d.value === 'string' ? d.value : (d.masked ? 'REPLACE_ME' : '');
      lines.push(`  await page.locator(${jsString(selector)}).fill(${jsString(fillVal)});`);
    } else {
      lines.push(`  // DOM ${d.action || 'event'} on ${selector}`);
    }
    prevTs = ev.ts;
  }

  lines.push('');
  if (firstFailedNet) {
    lines.push(`  // Captured failure: ${firstFailedNet.data?.method} ${firstFailedNet.data?.url} -> ${firstFailedNet.data?.status}`);
    lines.push(`  expect(failedResponses.some((r) => r.status === ${Number(firstFailedNet.data?.status || 500)})).toBeTruthy();`);
  } else if (firstError) {
    lines.push(`  // Captured error: ${firstError.summary}`);
    lines.push(`  expect(consoleErrors.length).toBeGreaterThan(0);`);
  } else {
    lines.push(`  expect(failedResponses).toHaveLength(0);`);
  }
  lines.push(`});`);
  lines.push('');
  return lines.join('\n');
}

/**
 * Generate an issue-ready Markdown bug ticket with timeline, network table,
 * git dirty diff, curl commands, and Playwright reproduction script.
 */
export function generateReproTicket(capsule, options = {}) {
  const format = (options.format || 'markdown').toLowerCase();
  if (format === 'playwright') return generatePlaywrightScript(capsule, options);
  if (format === 'playwright-mock') return generatePlaywrightMockScript(capsule, options);
  if (format === 'curl') return generateCurlScript(capsule, options);
  if (format === 'fetch') return generateFetchScript(capsule, options);
  if (format === 'postman') return `${JSON.stringify(exportPostmanCollection(capsule, options), null, 2)}\n`;
  if (format === 'openapi') return `${JSON.stringify(exportOpenApiStub(capsule, options), null, 2)}\n`;
  if (format === 'graphql') return `${JSON.stringify(extractGraphqlOperations(capsule, options), null, 2)}\n`;

  const info = summarizeCapsule(capsule);
  const startTs = capsule.summary?.startTs ?? 0;
  const durationSec = ((capsule.summary?.durationMs || 0) / 1000).toFixed(2);
  const shortSha = (capsule.integrity?.sha256 || '').slice(0, 16);

  const timelineEvents = capsule.events
    .filter((e) => e.type !== 'frame')
    .slice(0, 24)
    .map((e) => {
      const offset = formatRelMs(e.ts - startTs).padStart(6, ' ');
      return `| \`T+${offset}\` | \`${e.type}\` | \`${e.severity}\` | ${String(e.summary).replaceAll('|', '\\|')} |`;
    });

  const netRows = info.failedNetwork.length > 0
    ? info.failedNetwork.map(
      (r) => `| \`${r.method}\` | \`${r.url}\` | **${r.status}** | ${r.durationMs}ms | \`${r.requestId || '-'}\` |`
    )
    : ['| - | No HTTP 4xx/5xx responses captured | - | - | - |'];

  const lat = info.latency;
  const timingRows = lat.requests.length > 0
    ? lat.requests.slice(0, 20).map(
      (r) => `| \`${r.method}\` | \`${r.url.replaceAll('|', '\\|')}\` | ${r.status || 'ERR'} | ${r.durationMs}ms | ${r.dnsMs}/${r.connectMs}/${r.waitMs}/${r.receiveMs}ms |`
    )
    : ['| - | No HTTP requests captured | - | - | - |'];

  const sections = [
    `# Bug Report: ${capsule.title}`,
    '',
    `> Captured with **repro-capsule** (\`${capsule.id}\`) · SHA-256 \`${shortSha}...\` (${info.integrity.valid ? 'VERIFIED' : 'INVALID'}) · ${info.redaction.count} secret(s) redacted`,
    '',
    capsule.description || '',
    '',
    '## Summary',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Capsule ID | \`${capsule.id}\` |`,
    `| Format | \`${capsule.format}\` |`,
    `| Integrity | \`${info.integrity.valid ? 'valid' : 'invalid'}\` (\`${capsule.integrity?.sha256}\`) |`,
    `| Captured Window | ${durationSec}s (rolling ${Math.round((capsule.windowMs || 60000) / 1000)}s buffer) |`,
    `| Events | ${capsule.summary?.eventCount || 0} total (${capsule.summary?.errorCount || 0} errors, ${capsule.summary?.failedRequests || 0} failed HTTP) |`,
    `| Latency (P50 / P95 / Max) | ${lat.p50Ms}ms / ${lat.p95Ms}ms / ${lat.maxMs}ms (avg TTFB ${lat.avgWaitMs}ms) |`,
    `| Environment | ${capsule.environment?.app} · ${capsule.environment?.route} · ${capsule.environment?.browser} |`,
    `| Git State | \`${info.git.branch}\` @ \`${(info.git.commit || '').slice(0, 7) || 'unknown'}\` (${info.git.modifiedFiles.length} dirty file(s)) |`,
    `| Redacted Secrets | ${info.redaction.count} item(s) scrubbed |`,
    '',
    '## Primary Error',
    '',
    info.summary?.primaryError
      ? `\`\`\`text\n${info.summary.primaryError.summary}\n\`\`\``
      : '_No runtime error event captured._',
    '',
    '## Request Timing Summary',
    '',
    `Requests: **${lat.count}** (2xx: ${lat.ok2xx}, 3xx: ${lat.redirect3xx}, 4xx: ${lat.client4xx}, 5xx: ${lat.server5xx}, ERR: ${lat.networkErr}) · Min **${lat.minMs}ms** · Avg **${lat.avgMs}ms** · **P50 ${lat.p50Ms}ms** · **P95 ${lat.p95Ms}ms** · Max **${lat.maxMs}ms**`,
    '',
    '| Method | URL | Status | Total | DNS/Conn/Wait/Recv |',
    '| --- | --- | --- | --- | --- |',
    ...timingRows,
    '',
    '## Failed Network Requests',
    '',
    '| Method | URL | Status | Latency | Request ID |',
    '| --- | --- | --- | --- | --- |',
    ...netRows,
    '',
    '## Correlated Timeline',
    '',
    '| Offset | Type | Severity | Summary |',
    '| --- | --- | --- | --- |',
    ...timelineEvents,
    '',
    '## Reproduction (`curl`)',
    '',
    '```bash',
    generateCurlScript(capsule, options).trimEnd(),
    '```',
    '',
    '## Reproduction (Playwright)',
    '',
    '```javascript',
    generatePlaywrightScript(capsule, options).trimEnd(),
    '```',
  ];

  if (capsule.git?.diff) {
    sections.push(
      '',
      '## Git Dirty Diff Snapshot',
      '',
      '```diff',
      capsule.git.diff.trimEnd(),
      '```'
    );
  }

  return `${sections.join('\n')}\n`;
}

// ── Minimal MCP JSON-RPC 2.0 tool definitions & dispatcher ───────────────────

export const MCP_TOOLS = Object.freeze([
  {
    name: 'list_capsules',
    description: 'List all available frozen bug capsules with integrity status, event counts, and git context.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'get_capsule_summary',
    description: 'Return environment metadata, git dirty snapshot, SHA-256 verification, redaction stats, and failed/slow HTTP requests for a capsule.',
    inputSchema: {
      type: 'object',
      properties: {
        capsule_id: { type: 'string', description: 'Capsule identifier (e.g. checkout-500-race).' },
      },
      required: ['capsule_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'query_capsule_events',
    description: 'Filter correlated events inside a capsule by type, severity, search text, HTTP status, and pagination.',
    inputSchema: {
      type: 'object',
      properties: {
        capsule_id: { type: 'string', description: 'Capsule identifier.' },
        type: { type: 'string', enum: ['console', 'network', 'dom', 'error', 'git', 'frame', 'note'] },
        severity: { type: 'string', enum: ['debug', 'info', 'warn', 'error', 'fatal'] },
        search: { type: 'string', description: 'Case-insensitive substring match against summary and JSON payload.' },
        status_min: { type: 'number', description: 'Minimum HTTP status code (applies to network events).' },
        offset: { type: 'integer', minimum: 0 },
        limit: { type: 'integer', minimum: 1, maximum: 500 },
      },
      required: ['capsule_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'export_repro_script',
    description: 'Generate a runnable bug reproduction artifact (markdown ticket, playwright spec, playwright-mock page.route spec, curl script, fetch script, Postman v2.1 collection, OpenAPI 3.0 stub, or graphql operation summary).',
    inputSchema: {
      type: 'object',
      properties: {
        capsule_id: { type: 'string', description: 'Capsule identifier.' },
        format: { type: 'string', enum: ['markdown', 'playwright', 'playwright-mock', 'curl', 'fetch', 'postman', 'openapi', 'graphql'], default: 'markdown' },
        base_url: { type: 'string', description: 'Optional target base URL (defaults to http://localhost:3000).' },
      },
      required: ['capsule_id'],
      additionalProperties: false,
    },
  },
]);

export function filterCapsuleEvents(capsule, query = {}) {
  const {
    type,
    severity,
    search,
    statusMin,
    offset = 0,
    limit = 100,
  } = query;

  const q = typeof search === 'string' && search.trim() ? search.trim().toLowerCase() : null;
  const minStatus = statusMin !== undefined && statusMin !== null && statusMin !== ''
    ? Number(statusMin)
    : null;

  const matched = [];
  for (const ev of Array.isArray(capsule?.events) ? capsule.events : []) {
    if (!ev || typeof ev !== 'object') continue;
    if (type && type !== 'all' && ev.type !== type) continue;
    if (severity && severity !== 'all' && ev.severity !== severity) continue;
    if (minStatus !== null && Number.isFinite(minStatus)) {
      if (ev.type !== 'network' || Number(ev.data?.status || 0) < minStatus) continue;
    }
    if (q) {
      const hay = `${ev.type} ${ev.severity} ${ev.summary} ${JSON.stringify(ev.data || {})}`.toLowerCase();
      if (!hay.includes(q)) continue;
    }
    matched.push(ev);
  }

  const safeOffset = Math.max(0, Number(offset) || 0);
  const safeLimit = Math.min(500, Math.max(1, Number(limit) || 100));
  return {
    total: matched.length,
    offset: safeOffset,
    limit: safeLimit,
    events: matched.slice(safeOffset, safeOffset + safeLimit),
  };
}

export function createMcpHandlers(getCapsules) {
  const resolveList = () => (typeof getCapsules === 'function' ? getCapsules() : getCapsules || []);

  const findCapsule = (id) => {
    const cap = resolveList().find((c) => c.id === id);
    if (!cap) {
      const err = new Error(`Capsule not found: ${id}`);
      err.code = -32602;
      throw err;
    }
    return cap;
  };

  return {
    listTools: () => MCP_TOOLS,
    callTool: (name, args = {}) => {
      switch (name) {
        case 'list_capsules': {
          const items = resolveList().map((cap) => {
            const v = verifyCapsule(cap);
            return {
              id: cap.id,
              title: cap.title,
              createdAt: cap.createdAt,
              durationMs: cap.summary?.durationMs || 0,
              eventCount: cap.summary?.eventCount || 0,
              errorCount: cap.summary?.errorCount || 0,
              failedRequests: cap.summary?.failedRequests || 0,
              redactedCount: cap.redaction?.count || 0,
              branch: cap.git?.branch || 'unknown',
              integrityValid: v.valid,
              sha256: cap.integrity?.sha256,
            };
          });
          return { capsules: items, count: items.length };
        }
        case 'get_capsule_summary': {
          if (!args.capsule_id) {
            const err = new Error('Missing required argument: capsule_id');
            err.code = -32602;
            throw err;
          }
          return summarizeCapsule(findCapsule(args.capsule_id));
        }
        case 'query_capsule_events': {
          if (!args.capsule_id) {
            const err = new Error('Missing required argument: capsule_id');
            err.code = -32602;
            throw err;
          }
          const cap = findCapsule(args.capsule_id);
          return filterCapsuleEvents(cap, {
            type: args.type,
            severity: args.severity,
            search: args.search,
            statusMin: args.status_min,
            offset: args.offset,
            limit: args.limit,
          });
        }
        case 'export_repro_script': {
          if (!args.capsule_id) {
            const err = new Error('Missing required argument: capsule_id');
            err.code = -32602;
            throw err;
          }
          const cap = findCapsule(args.capsule_id);
          const format = args.format || 'markdown';
          const content = generateReproTicket(cap, {
            format,
            baseUrl: args.base_url || 'http://localhost:3000',
          });
          return {
            capsule_id: cap.id,
            format,
            content,
          };
        }
        default: {
          const err = new Error(`Unknown MCP tool: ${name}`);
          err.code = -32601;
          throw err;
        }
      }
    },
  };
}

/**
 * Handle a single JSON-RPC 2.0 MCP message.
 * Returns null for notifications that require no response.
 */
export function handleJsonRpcRequest(message, handlers) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: message?.id ?? null,
      error: { code: -32600, message: 'Invalid Request: expected JSON-RPC 2.0 object' },
    };
  }

  const { id, method, params } = message;
  const isNotification = id === undefined;

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: 'repro-capsule',
          version: '1.0.0',
        },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: handlers.listTools(),
      },
    };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const rawArgs = params?.arguments;
    const toolArgs = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};
    if (!toolName || typeof toolName !== 'string') {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Missing tool name in tools/call params' },
      };
    }
    try {
      const payload = handlers.callTool(toolName, toolArgs);
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2),
            },
          ],
          structuredContent: payload,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: err.message || String(err) }],
        },
      };
    }
  }

  if (isNotification) return null;

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

/**
 * Start a stdio newline-delimited JSON-RPC 2.0 MCP server.
 */
export function startMcpStdioServer(getCapsules) {
  const handlers = createMcpHandlers(getCapsules);
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(`${JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON' },
      })}\n`);
      return;
    }

    const response = handleJsonRpcRequest(parsed, handlers);
    if (response !== null) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  });

  return rl;
}
