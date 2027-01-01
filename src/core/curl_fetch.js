/**
 * Zero-dependency cURL and fetch() snippet importer & generator.
 * Converts pasted shell `curl` commands or JS `fetch(...)` calls into
 * redacted, SHA-256 sealed repro capsules (no eval / new Function).
 */

import fs from 'node:fs';
import path from 'node:path';
import { RingBuffer } from './ring_buffer.js';
import { freezeCapsule } from './capsule.js';

function tokenizeShell(command) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let hasToken = false;

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === '"' ) {
        quote = null;
      } else if (ch === '\\' && i + 1 < command.length && ['"', '\\', '$', '`', '\n'].includes(command[i + 1])) {
        const next = command[i + 1];
        if (next !== '\n') cur += next;
        i += 1;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < command.length) {
      const next = command[i + 1];
      if (next !== '\n') {
        cur += next;
        hasToken = true;
      }
      i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(cur);
        cur = '';
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(cur);
  return tokens;
}

function tryParseJsonBody(body, contentType = '') {
  if (typeof body !== 'string' || !body.length) return null;
  const trimmed = body.trim();
  if (/json/i.test(contentType) || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return body;
    }
  }
  return body;
}

function normalizeParsedUrl(rawUrl) {
  if (!rawUrl) return { url: '/', origin: '', pathname: '/' };
  try {
    const parsed = new URL(rawUrl);
    return { url: `${parsed.pathname}${parsed.search}`, origin: parsed.origin, pathname: parsed.pathname };
  } catch {
    return { url: rawUrl, origin: '', pathname: rawUrl.split('?')[0] || '/' };
  }
}

/**
 * Parse one or more `curl` commands (supports backslash line continuations,
 * quoted strings, -X, -H, -d/--data/--data-raw/--data-binary, -u, -b, -G).
 * @param {string} scriptText
 * @returns {Array<{ method: string, url: string, rawUrl: string, headers: Record<string,string>, body: any }>}
 */
export function parseCurlCommands(scriptText) {
  const joined = String(scriptText || '')
    .replace(/\r\n/g, '\n')
    .replace(/\\\n/g, ' ');

  const commands = [];
  let buf = '';
  for (const rawLine of joined.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('set -') || line.startsWith('export ') || /^[A-Z_][A-Z0-9_]*=/.test(line)) {
      continue;
    }
    if (/^curl(?:\.exe)?\s+/i.test(line)) {
      if (buf) commands.push(buf);
      buf = line;
    } else if (buf) {
      buf += ` ${line}`;
    }
  }
  if (buf) commands.push(buf);

  const parsedList = [];
  for (const cmd of commands) {
    const tokens = tokenizeShell(cmd);
    if (tokens.length < 2) continue;

    let method = null;
    let rawUrl = '';
    const headers = {};
    const bodyParts = [];
    let forceGet = false;

    for (let i = 1; i < tokens.length; i += 1) {
      const tok = tokens[i];
      const next = () => (i + 1 < tokens.length ? tokens[++i] : '');

      if (tok === '-X' || tok === '--request') {
        method = next().toUpperCase();
      } else if (tok === '-H' || tok === '--header') {
        const hdr = next();
        const colon = hdr.indexOf(':');
        if (colon > 0) {
          const k = hdr.slice(0, colon).trim().toLowerCase();
          const v = hdr.slice(colon + 1).trim();
          headers[k] = v;
        }
      } else if (tok === '-d' || tok === '--data' || tok === '--data-raw' || tok === '--data-binary' || tok === '--data-urlencode' || tok === '--json') {
        const val = next();
        if (tok === '--json' && !headers['content-type']) {
          headers['content-type'] = 'application/json';
        }
        bodyParts.push(val);
      } else if (tok === '-u' || tok === '--user') {
        const creds = next();
        const b64 = Buffer.from(creds, 'utf8').toString('base64');
        headers.authorization = `Basic ${b64}`;
      } else if (tok === '-b' || tok === '--cookie') {
        headers.cookie = next();
      } else if (tok === '-G' || tok === '--get') {
        forceGet = true;
      } else if (tok === '--url') {
        rawUrl = next();
      } else if (tok === '-A' || tok === '--user-agent') {
        headers['user-agent'] = next();
      } else if (tok.startsWith('-')) {
        // Skip known value-taking flags safely
        if (['-o', '--output', '-w', '--write-out', '-m', '--max-time', '--connect-timeout', '-F', '--form', '--cert', '--key'].includes(tok)) {
          next();
        }
      } else if (!rawUrl && /^https?:\/\/|^\$\{?[A-Z_]|^\//i.test(tok)) {
        rawUrl = tok;
      }
    }

    if (!rawUrl) continue;
    let finalUrl = rawUrl;
    let rawBody = null;
    if (bodyParts.length > 0) {
      if (forceGet) {
        const sep = finalUrl.includes('?') ? '&' : '?';
        finalUrl = `${finalUrl}${sep}${bodyParts.join('&')}`;
      } else {
        rawBody = bodyParts.length === 1 ? bodyParts[0] : bodyParts.join('&');
      }
    }
    const finalMethod = method || (rawBody !== null ? 'POST' : 'GET');
    const norm = normalizeParsedUrl(finalUrl);
    parsedList.push({
      method: finalMethod,
      rawUrl: finalUrl,
      url: norm.url,
      origin: norm.origin,
      headers,
      body: rawBody !== null ? tryParseJsonBody(rawBody, headers['content-type']) : null,
    });
  }

  return parsedList;
}

/**
 * Safely parse one or more JavaScript `fetch(url, init)` snippets without eval.
 * @param {string} snippet
 */
export function parseFetchCalls(snippet) {
  const src = String(snippet || '');
  const results = [];
  const callRe = /\bfetch\s*\(/g;
  let match;

  while ((match = callRe.exec(src)) !== null) {
    let idx = match.index + match[0].length;
    let depth = 1;
    let inStr = null;
    const start = idx;

    while (idx < src.length && depth > 0) {
      const ch = src[idx];
      if (inStr) {
        if (ch === '\\') idx += 1;
        else if (ch === inStr) inStr = null;
      } else if (ch === '"' || ch === "'" || ch === '`') {
        inStr = ch;
      } else if (ch === '(') {
        depth += 1;
      } else if (ch === ')') {
        depth -= 1;
      }
      idx += 1;
    }

    const argsStr = src.slice(start, Math.max(start, idx - 1)).trim();
    if (!argsStr) continue;

    // Extract first argument (URL string literal)
    const urlMatch = argsStr.match(/^\s*(['"`])([\s\S]*?)\1/);
    if (!urlMatch) continue;
    const rawUrl = urlMatch[2];
    const rest = argsStr.slice(urlMatch[0].length).replace(/^\s*,\s*/, '').trim();

    let method = 'GET';
    const headers = {};
    let body = null;

    if (rest) {
      const methodMatch = rest.match(/\bmethod\s*:\s*['"]([^'"]+)['"]/i);
      if (methodMatch) method = methodMatch[1].toUpperCase();

      const hdrBlock = rest.match(/\bheaders\s*:\s*\{([\s\S]*?)\}/i);
      if (hdrBlock) {
        const pairRe = /(?:['"]([^'"]+)['"]|([A-Za-z_$][\w$-]*))\s*:\s*(['"`])([\s\S]*?)\3/g;
        let hm;
        while ((hm = pairRe.exec(hdrBlock[1])) !== null) {
          const k = (hm[1] || hm[2] || '').toLowerCase();
          if (k) headers[k] = hm[4];
        }
      }

      const jsonBodyMatch = rest.match(/\bbody\s*:\s*JSON\.stringify\s*\((\{[\s\S]*?\}|\[[\s\S]*?\])\s*\)/i);
      if (jsonBodyMatch) {
        const candidate = jsonBodyMatch[1]
          .replace(/([{,]\s*)([A-Za-z_$][\w$]*)\s*:/g, '$1"$2":')
          .replace(/'([^']*)'/g, '"$1"')
          .replace(/,\s*([}\]])/g, '$1');
        try {
          body = JSON.parse(candidate);
        } catch {
          body = jsonBodyMatch[1];
        }
      } else {
        const strBodyMatch = rest.match(/\bbody\s*:\s*(['"`])([\s\S]*?)\1/i);
        if (strBodyMatch) {
          body = tryParseJsonBody(strBodyMatch[2], headers['content-type']);
        }
      }
    }

    const norm = normalizeParsedUrl(rawUrl);
    results.push({
      method,
      rawUrl,
      url: norm.url,
      origin: norm.origin,
      headers,
      body,
    });
  }

  return results;
}

function buildCapsuleFromRequests(requests, sourceLabel, options = {}) {
  const baseTs = options.baseTs ?? Date.parse('2027-01-01T00:00:00.000Z');
  const ring = new RingBuffer({
    windowMs: Math.max(60_000, requests.length * 1000 + 5_000),
    maxEvents: Math.max(500, requests.length + 10),
    clock: () => baseTs + requests.length * 500,
  });

  let primaryOrigin = '';
  for (let i = 0; i < requests.length; i += 1) {
    const r = requests[i];
    if (!primaryOrigin && r.origin) primaryOrigin = r.origin;
    ring.network(
      {
        method: r.method,
        url: r.url,
        status: Number(options.defaultStatus ?? 0),
        statusText: 'Captured Input',
        durationMs: 0,
        requestHeaders: r.headers,
        requestBody: r.body,
        initiator: sourceLabel,
      },
      baseTs + i * 500
    );
  }

  return freezeCapsule(ring, {
    id: options.id,
    title: options.title || `${sourceLabel} Import (${requests.length} requests)`,
    description: options.description || `Imported ${requests.length} HTTP request(s) from ${sourceLabel} with automatic secret/PII redaction and SHA-256 sealing.`,
    createdAt: new Date(baseTs + requests.length * 500).toISOString(),
    environment: {
      app: primaryOrigin || sourceLabel,
      route: requests[0]?.url?.split('?')[0] || '/',
      viewport: 'cli',
      browser: sourceLabel,
      os: process.platform,
      node: process.version,
    },
    git: {
      branch: sourceLabel,
      commit: '',
      dirty: false,
      modifiedFiles: [],
      diffSummary: `Imported ${requests.length} request(s)`,
      diff: '',
    },
  });
}

export function importCurlScript(scriptText, options = {}) {
  const requests = parseCurlCommands(scriptText);
  if (requests.length === 0) {
    throw new Error('No valid curl commands found in input');
  }
  return {
    capsule: buildCapsuleFromRequests(requests, 'curl-import', options),
    importedCount: requests.length,
    requests,
  };
}

export function importFetchSnippet(snippet, options = {}) {
  const requests = parseFetchCalls(snippet);
  if (requests.length === 0) {
    throw new Error('No valid fetch() calls found in input');
  }
  return {
    capsule: buildCapsuleFromRequests(requests, 'fetch-import', options),
    importedCount: requests.length,
    requests,
  };
}

export function importCurlFile(filePath, options = {}) {
  const abs = path.resolve(filePath);
  return importCurlScript(fs.readFileSync(abs, 'utf8'), {
    title: options.title || `cURL Import: ${path.basename(abs)}`,
    ...options,
  });
}

export function importFetchFile(filePath, options = {}) {
  const abs = path.resolve(filePath);
  return importFetchSnippet(fs.readFileSync(abs, 'utf8'), {
    title: options.title || `fetch() Import: ${path.basename(abs)}`,
    ...options,
  });
}

/**
 * Generate a runnable Node 20+/browser ESM `fetch()` reproduction script from a capsule.
 * @param {object} capsule
 * @param {{ baseUrl?: string }} [options]
 */
export function generateFetchScript(capsule, options = {}) {
  const baseUrl = options.baseUrl || 'http://localhost:3000';
  const targets = (Array.isArray(capsule?.events) ? capsule.events : []).filter(
    (e) => e && e.type === 'network' && (Number(e.data?.status || 0) >= 400 || e.data?.failed || e.data?.method !== 'GET' || capsule.events.filter((x) => x?.type === 'network').length <= 3)
  );

  const lines = [
    `// Auto-generated by repro-capsule v3.0 from ${capsule.id}`,
    `// SHA-256: ${capsule.integrity?.sha256 || 'unverified'}`,
    `const BASE_URL = process.env.BASE_URL || ${JSON.stringify(baseUrl)};`,
    '',
    'async function replay() {',
  ];

  if (targets.length === 0) {
    lines.push('  console.log("No failed or mutating HTTP requests captured in this capsule.");');
    lines.push('}');
    lines.push('replay().catch((err) => { console.error(err); process.exitCode = 1; });');
    return `${lines.join('\n')}\n`;
  }

  for (let i = 0; i < targets.length; i += 1) {
    const d = targets[i].data || {};
    const method = (d.method || 'GET').toUpperCase();
    const rawUrl = d.url || '/';
    const urlExpr = /^https?:\/\//i.test(rawUrl)
      ? JSON.stringify(rawUrl)
      : `\`\${BASE_URL}${rawUrl.replaceAll('`', '\\`')}\``;

    const cleanHeaders = {};
    for (const [k, v] of Object.entries(d.requestHeaders || {})) {
      if (k.toLowerCase() === 'content-length' || k.toLowerCase() === 'host') continue;
      cleanHeaders[k] = v;
    }

    const initObj = { method };
    if (Object.keys(cleanHeaders).length > 0) initObj.headers = cleanHeaders;

    lines.push(`  // Step ${i + 1}: expected captured status ${d.status || 'ERR'} (${d.durationMs || 0}ms)`);
    let initStr = JSON.stringify(initObj, null, 4).replace(/\n/g, '\n  ');
    if (d.requestBody !== null && d.requestBody !== undefined) {
      const bodyExpr = typeof d.requestBody === 'string'
        ? JSON.stringify(d.requestBody)
        : `JSON.stringify(${JSON.stringify(d.requestBody)})`;
      initStr = initStr.replace(/\n  \}$/, `,\n    "body": ${bodyExpr}\n  }`);
    }
    lines.push(`  const res${i + 1} = await fetch(${urlExpr}, ${initStr});`);
    lines.push(`  console.log(${JSON.stringify(`${method} ${rawUrl}`)}, '->', res${i + 1}.status);`);
    lines.push('');
  }

  lines.push('}');
  lines.push('replay().catch((err) => { console.error(err); process.exitCode = 1; });');
  return `${lines.join('\n')}\n`;
}
