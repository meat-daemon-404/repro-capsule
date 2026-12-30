/**
 * HAR 1.2 -> repro-capsule importer.
 * Converts browser DevTools `.har` exports into immutable, secret-redacted,
 * SHA-256 sealed `.capsule.json` bundles with optional static-asset filtering
 * and preserved timing breakdowns.
 */

import fs from 'node:fs';
import path from 'node:path';
import { RingBuffer } from './ring_buffer.js';
import { freezeCapsule } from './capsule.js';

const STATIC_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico', '.svg', '.bmp',
  '.css', '.scss', '.less',
  '.js', '.mjs', '.cjs', '.map',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp4', '.webm', '.mp3', '.wav', '.ogg',
]);

const STATIC_MIME_PREFIXES = [
  'image/',
  'font/',
  'text/css',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'application/font-',
  'audio/',
  'video/',
];

const MAX_BODY_CHARS = 32_768;

function isStaticAsset(entry) {
  const rawUrl = String(entry?.request?.url || '');
  let pathname = rawUrl;
  try {
    pathname = new URL(rawUrl).pathname;
  } catch {
    const q = rawUrl.indexOf('?');
    pathname = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
  }
  const lowerPath = pathname.toLowerCase();
  const dot = lowerPath.lastIndexOf('.');
  if (dot !== -1 && STATIC_EXTENSIONS.has(lowerPath.slice(dot))) {
    return true;
  }

  const mime = String(entry?.response?.content?.mimeType || '').toLowerCase();
  if (mime && STATIC_MIME_PREFIXES.some((prefix) => mime.startsWith(prefix))) {
    return true;
  }

  const resourceType = String(entry?._resourceType || '').toLowerCase();
  if (['image', 'stylesheet', 'script', 'font', 'media', 'other'].includes(resourceType)) {
    return true;
  }

  return false;
}

function headersArrayToObject(headers) {
  const out = {};
  if (!Array.isArray(headers)) return out;
  for (const h of headers) {
    if (!h || typeof h.name !== 'string') continue;
    const key = h.name.toLowerCase();
    // Skip HTTP/2 pseudo-headers that break curl reproduction.
    if (key.startsWith(':')) continue;
    if (out[key] !== undefined) {
      out[key] = Array.isArray(out[key]) ? [...out[key], String(h.value ?? '')] : [out[key], String(h.value ?? '')];
    } else {
      out[key] = String(h.value ?? '');
    }
  }
  return out;
}

function safeParseBody(text, mimeType = '') {
  if (typeof text !== 'string' || text.length === 0) return null;
  const trimmed = text.length > MAX_BODY_CHARS ? `${text.slice(0, MAX_BODY_CHARS)}…[truncated]` : text;
  if (/json/i.test(mimeType) || (trimmed.startsWith('{') || trimmed.startsWith('['))) {
    try {
      return JSON.parse(text);
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function normalizeTimings(rawTimings, totalTimeMs) {
  const clean = (v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.round(v) : 0);
  if (!rawTimings || typeof rawTimings !== 'object') {
    return {
      dns: 0,
      connect: 0,
      wait: Math.round(Math.max(0, totalTimeMs || 0)),
      receive: 0,
    };
  }
  const dns = clean(rawTimings.dns);
  const connect = clean(rawTimings.connect) + clean(rawTimings.ssl);
  const wait = clean(rawTimings.wait) + clean(rawTimings.send);
  const receive = clean(rawTimings.receive);
  const sum = dns + connect + wait + receive;
  if (sum === 0 && totalTimeMs > 0) {
    return { dns: 0, connect: 0, wait: Math.round(totalTimeMs), receive: 0 };
  }
  return { dns, connect, wait, receive };
}

function normalizeHarUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return { url: '/', origin: '', pathname: '/' };
  try {
    const parsed = new URL(rawUrl);
    return {
      url: `${parsed.pathname}${parsed.search}`,
      origin: parsed.origin,
      pathname: parsed.pathname,
    };
  } catch {
    return { url: rawUrl, origin: '', pathname: rawUrl.split('?')[0] || '/' };
  }
}

/**
 * Parse a HAR 1.2 object into an immutable, secret-redacted, SHA-256 sealed capsule.
 * @param {object} harObject
 * @param {object} [options]
 * @param {boolean} [options.includeStatic=false] Include images, CSS, JS, fonts, and media.
 * @param {string} [options.id] Custom capsule ID.
 * @param {string} [options.title] Custom capsule title.
 * @param {string} [options.description] Custom capsule description.
 * @param {number} [options.windowMs] Override window size (defaults to span of imported entries, min 60s).
 * @param {number} [options.maxEvents=2000] Max retained events.
 * @returns {{ capsule: Readonly<object>, importStats: { totalEntries: number, imported: number, skippedStatic: number, failedRequests: number, origins: string[] } }}
 */
export function importHarObject(harObject, options = {}) {
  if (!harObject || typeof harObject !== 'object' || !harObject.log || typeof harObject.log !== 'object') {
    throw new Error('Invalid HAR file: missing top-level "log" object');
  }

  const rawEntries = Array.isArray(harObject.log.entries) ? harObject.log.entries : [];
  const includeStatic = Boolean(options.includeStatic);
  const maxEvents = Number.isInteger(options.maxEvents) && options.maxEvents > 0 ? options.maxEvents : 2_000;

  const datedEntries = [];
  let skippedStatic = 0;
  let failedRequests = 0;
  const originSet = new Set();

  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i];
    if (!entry || typeof entry !== 'object' || !entry.request) continue;
    if (!includeStatic && isStaticAsset(entry)) {
      skippedStatic += 1;
      continue;
    }

    const parsedTs = Date.parse(entry.startedDateTime || '');
    const ts = Number.isFinite(parsedTs) ? parsedTs : Date.now() + i;
    datedEntries.push({ entry, ts, idx: i });
  }

  datedEntries.sort((a, b) => a.ts - b.ts || a.idx - b.idx);

  const minTs = datedEntries.length > 0 ? datedEntries[0].ts : Date.now();
  const maxTs = datedEntries.length > 0 ? datedEntries[datedEntries.length - 1].ts : minTs;
  const spanMs = Math.max(0, maxTs - minTs);
  const windowMs = Number.isFinite(options.windowMs) && options.windowMs > 0
    ? Number(options.windowMs)
    : Math.max(60_000, spanMs + 1_000);

  const ring = new RingBuffer({
    windowMs,
    maxEvents,
    maxBytes: 16 * 1024 * 1024,
    clock: () => maxTs,
  });

  let primaryOrigin = '';
  let primaryRoute = '/';

  for (const { entry, ts } of datedEntries) {
    const req = entry.request || {};
    const res = entry.response || {};
    const { url, origin, pathname } = normalizeHarUrl(req.url);
    if (origin) {
      originSet.add(origin);
      if (!primaryOrigin) primaryOrigin = origin;
    }
    if (primaryRoute === '/' && pathname && !pathname.startsWith('/api/')) {
      primaryRoute = pathname;
    }

    const method = String(req.method || 'GET').toUpperCase();
    const status = Number.isFinite(Number(res.status)) ? Number(res.status) : 0;
    const rawTime = Number(entry.time);
    const durationMs = Number.isFinite(rawTime) && rawTime > 0 ? Math.round(rawTime) : 0;
    const failed = status === 0 || status >= 500 || Boolean(res._error);

    if (status >= 400 || failed) {
      failedRequests += 1;
    }

    const reqHeaders = headersArrayToObject(req.headers);
    const resHeaders = headersArrayToObject(res.headers);
    const reqMime = req.postData?.mimeType || reqHeaders['content-type'] || '';
    const resMime = res.content?.mimeType || resHeaders['content-type'] || '';

    const requestBody = req.postData?.text !== undefined
      ? safeParseBody(req.postData.text, reqMime)
      : (Array.isArray(req.postData?.params) && req.postData.params.length > 0
        ? Object.fromEntries(req.postData.params.map((p) => [p.name, p.value ?? '']))
        : null);

    const responseBody = res.content?.text !== undefined
      ? (res.content.encoding === 'base64'
        ? `[base64 payload · ${res.content.text.length} chars]`
        : safeParseBody(res.content.text, resMime))
      : null;

    ring.network(
      {
        method,
        url,
        status,
        statusText: res.statusText || (status === 0 ? 'Network Error' : ''),
        durationMs,
        timings: normalizeTimings(entry.timings, durationMs),
        requestHeaders: reqHeaders,
        responseHeaders: resHeaders,
        requestBody,
        responseBody,
        initiator: entry._initiator?.url || entry.pageref || 'har-import',
        failed,
      },
      ts
    );

    if (failed) {
      const reason = res._error || res.statusText || `HTTP ${status || 'Network Error'}`;
      ring.error(
        {
          name: status >= 500 ? 'HarHttpServerError' : 'HarNetworkError',
          message: `${method} ${url} failed (${status || 'ERR'}: ${reason})`,
          stack: '',
        },
        { source: 'har-import', status, url },
        ts + 1
      );
    }
  }

  const creator = harObject.log.creator?.name
    ? `${harObject.log.creator.name}${harObject.log.creator.version ? ` ${harObject.log.creator.version}` : ''}`
    : 'DevTools HAR';
  const pageTitle = harObject.log.pages?.[0]?.title || '';
  const origins = [...originSet];

  const title = options.title || (pageTitle ? `HAR Import: ${pageTitle}` : 'HAR 1.2 Forensic Capture');
  const description = options.description
    || `Imported ${datedEntries.length} HTTP call(s) from HAR ${harObject.log.version || '1.2'} (${creator})${skippedStatic > 0 ? `; filtered ${skippedStatic} static asset(s)` : ''}.`;

  const capsule = freezeCapsule(ring, {
    id: options.id,
    title,
    description,
    createdAt: new Date(maxTs).toISOString(),
    windowMs,
    environment: {
      app: primaryOrigin || creator,
      route: primaryRoute,
      viewport: 'unknown',
      browser: creator,
      os: process.platform,
      node: process.version,
    },
    git: {
      branch: 'har-import',
      commit: '',
      dirty: false,
      modifiedFiles: [],
      diffSummary: `Imported from HAR (${origins.length} origin(s))`,
      diff: '',
    },
  });

  return {
    capsule,
    importStats: {
      totalEntries: rawEntries.length,
      imported: datedEntries.length,
      skippedStatic,
      failedRequests,
      origins,
    },
  };
}

/**
 * Load and convert a `.har` file on disk into a sealed capsule.
 * @param {string} filePath
 * @param {object} [options]
 */
export function importHarFile(filePath, options = {}) {
  const abs = path.resolve(filePath);
  const raw = fs.readFileSync(abs, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Failed to parse HAR JSON "${abs}": ${err.message}`);
  }
  const baseName = path.basename(abs, path.extname(abs));
  return importHarObject(parsed, {
    title: options.title || `HAR Import: ${baseName}`,
    ...options,
  });
}
