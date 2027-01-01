/**
 * Postman Collection v2.1 & OpenAPI 3.0.3 stub exporters for repro-capsule v3.1.
 * Derives structured, secret-redacted API artifacts directly from captured HTTP events
 * inside any immutable `.capsule.json` bundle (zero external dependencies).
 */

import crypto from 'node:crypto';

const POSTMAN_SCHEMA_V21 = 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json';
const OPENAPI_VERSION = '3.0.3';

const HOP_BY_HOP_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'accept-encoding',
]);

function stableUuid(seed) {
  const hex = crypto.createHash('sha256').update(String(seed), 'utf8').digest('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function parseUrlParts(rawUrl, fallbackBase = 'http://localhost:3000') {
  const s = String(rawUrl || '/');
  let fullUrl;
  try {
    fullUrl = /^https?:\/\//i.test(s) ? new URL(s) : new URL(s.startsWith('/') ? s : `/${s}`, fallbackBase);
  } catch {
    const cleanBase = fallbackBase.replace(/\/+$/, '');
    fullUrl = new URL('/', cleanBase);
  }

  const pathname = fullUrl.pathname || '/';
  const query = [];
  for (const [key, value] of fullUrl.searchParams.entries()) {
    query.push({ key, value });
  }

  return {
    full: fullUrl.toString(),
    origin: fullUrl.origin,
    protocol: fullUrl.protocol.replace(/:$/, ''),
    host: fullUrl.hostname.split('.'),
    port: fullUrl.port || undefined,
    path: pathname.split('/').filter(Boolean),
    pathname,
    query,
  };
}

function inferJsonSchema(value, depth = 0) {
  if (depth > 6) return { type: 'object' };
  if (value === null || value === undefined) return { type: 'string', nullable: true };
  if (Array.isArray(value)) {
    return {
      type: 'array',
      items: value.length > 0 ? inferJsonSchema(value[0], depth + 1) : {},
    };
  }
  const t = typeof value;
  if (t === 'boolean') return { type: 'boolean', example: value };
  if (t === 'number') {
    return Number.isInteger(value)
      ? { type: 'integer', example: value }
      : { type: 'number', example: value };
  }
  if (t === 'string') {
    return { type: 'string', example: value.length > 120 ? `${value.slice(0, 117)}...` : value };
  }
  if (t === 'object') {
    const properties = {};
    const required = [];
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      properties[k] = inferJsonSchema(v, depth + 1);
      if (v !== null) required.push(k);
    }
    const schema = { type: 'object', properties };
    if (required.length > 0) schema.required = required.sort();
    return schema;
  }
  return { type: 'string' };
}

function normalizePathTemplate(pathname) {
  return String(pathname || '/')
    .split('/')
    .map((seg) => {
      if (!seg) return seg;
      if (/^\d+$/.test(seg)) return '{id}';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return '{uuid}';
      if (/^(?:ord|cart|usr|req|sku|idem)[_-][A-Za-z0-9_-]{3,}$/i.test(seg)) return '{id}';
      return seg;
    })
    .join('/') || '/';
}

function collectNetworkEvents(capsule) {
  return (Array.isArray(capsule?.events) ? capsule.events : [])
    .filter((e) => e && e.type === 'network' && e.data && typeof e.data === 'object');
}

function sanitizeHeaders(headersObj) {
  const out = [];
  if (!headersObj || typeof headersObj !== 'object') return out;
  for (const [key, rawVal] of Object.entries(headersObj)) {
    const lower = String(key).toLowerCase();
    if (lower.startsWith(':') || HOP_BY_HOP_HEADERS.has(lower)) continue;
    const val = Array.isArray(rawVal) ? rawVal.join('; ') : String(rawVal ?? '');
    out.push({ key: String(key), value: val, type: 'text' });
  }
  return out;
}

/**
 * Export captured HTTP requests from a capsule into a Postman Collection v2.1 JSON object.
 * @param {object} capsule
 * @param {{ baseUrl?: string }} [options]
 */
export function exportPostmanCollection(capsule, options = {}) {
  const baseUrl = String(options.baseUrl || 'http://localhost:3000').replace(/\/+$/, '');
  const netEvents = collectNetworkEvents(capsule);
  const startTs = capsule?.summary?.startTs ?? (netEvents[0]?.ts || 0);

  const items = netEvents.map((ev, idx) => {
    const d = ev.data || {};
    const method = String(d.method || 'GET').toUpperCase();
    const parts = parseUrlParts(d.url, baseUrl);
    const hasCustomOrigin = /^https?:\/\//i.test(String(d.url || ''));
    const headers = sanitizeHeaders(d.requestHeaders);

    const urlObj = hasCustomOrigin
      ? {
          raw: parts.full,
          protocol: parts.protocol,
          host: parts.host,
          ...(parts.port ? { port: parts.port } : {}),
          path: parts.path,
          ...(parts.query.length > 0 ? { query: parts.query } : {}),
        }
      : {
          raw: `{{baseUrl}}${parts.pathname}${parts.query.length > 0 ? `?${new URLSearchParams(parts.query.map((q) => [q.key, q.value])).toString()}` : ''}`,
          host: ['{{baseUrl}}'],
          path: parts.path,
          ...(parts.query.length > 0 ? { query: parts.query } : {}),
        };

    const request = {
      method,
      header: headers,
      url: urlObj,
      description: `Captured at T+${((Math.max(0, (ev.ts || 0) - startTs)) / 1000).toFixed(2)}s · original status ${d.status || 'ERR'} (${Math.round(Number(d.durationMs || 0))}ms)${d.initiator ? ` · initiator: ${d.initiator}` : ''}`,
    };

    if (d.requestBody !== null && d.requestBody !== undefined) {
      const isJson = typeof d.requestBody !== 'string';
      request.body = {
        mode: 'raw',
        raw: isJson ? JSON.stringify(d.requestBody, null, 2) : String(d.requestBody),
        options: {
          raw: {
            language: isJson ? 'json' : 'text',
          },
        },
      };
    }

    const resHeaders = sanitizeHeaders(d.responseHeaders);
    const statusCode = Number(d.status || 0);
    const response = statusCode > 0
      ? [
          {
            name: `Captured ${statusCode} ${d.statusText || ''}`.trim(),
            originalRequest: structuredClone(request),
            status: d.statusText || String(statusCode),
            code: statusCode,
            _postman_previewlanguage: typeof d.responseBody === 'object' && d.responseBody !== null ? 'json' : 'text',
            header: resHeaders,
            body: d.responseBody !== null && d.responseBody !== undefined
              ? (typeof d.responseBody === 'string' ? d.responseBody : JSON.stringify(d.responseBody, null, 2))
              : '',
          },
        ]
      : [];

    const tests = statusCode > 0
      ? [
          `pm.test("Captured response status is ${statusCode}", function () {`,
          `  pm.response.to.have.status(${statusCode});`,
          `});`,
        ]
      : [];

    return {
      name: `[${String(idx + 1).padStart(2, '0')}] ${method} ${parts.pathname} (${statusCode || 'ERR'})`,
      request,
      response,
      ...(tests.length > 0
        ? {
            event: [
              {
                listen: 'test',
                script: {
                  type: 'text/javascript',
                  exec: tests,
                },
              },
            ],
          }
        : {}),
    };
  });

  return {
    info: {
      _postman_id: stableUuid(`repro-capsule:${capsule?.id || 'bundle'}:${capsule?.integrity?.sha256 || ''}`),
      name: `repro-capsule: ${capsule?.title || capsule?.id || 'Captured Session'}`,
      description: `${capsule?.description || 'Captured HTTP forensic session.'}\n\nCapsule ID: ${capsule?.id || 'unknown'}\nSHA-256: ${capsule?.integrity?.sha256 || 'unverified'}\nRedacted secrets: ${capsule?.redaction?.count || 0}`,
      schema: POSTMAN_SCHEMA_V21,
    },
    variable: [
      {
        key: 'baseUrl',
        value: baseUrl,
        type: 'string',
      },
    ],
    item: items,
  };
}

/**
 * Export an OpenAPI 3.0.3 JSON specification stub inferred from captured HTTP traffic.
 * @param {object} capsule
 * @param {{ baseUrl?: string }} [options]
 */
export function exportOpenApiStub(capsule, options = {}) {
  const baseUrl = String(options.baseUrl || 'http://localhost:3000').replace(/\/+$/, '');
  const netEvents = collectNetworkEvents(capsule);
  const paths = {};
  const serverSet = new Set([baseUrl]);
  let usesBearer = false;

  for (const ev of netEvents) {
    const d = ev.data || {};
    const method = String(d.method || 'GET').toLowerCase();
    const parts = parseUrlParts(d.url, baseUrl);
    if (/^https?:\/\//i.test(String(d.url || ''))) {
      serverSet.add(parts.origin);
    }

    const templatePath = normalizePathTemplate(parts.pathname);
    if (!paths[templatePath]) paths[templatePath] = {};

    const authHeader = d.requestHeaders?.authorization || d.requestHeaders?.Authorization;
    if (typeof authHeader === 'string' && /^Bearer\s+/i.test(authHeader)) {
      usesBearer = true;
    }

    if (!paths[templatePath][method]) {
      const pathParams = [...templatePath.matchAll(/\{([^}]+)\}/g)].map((m) => ({
        name: m[1],
        in: 'path',
        required: true,
        schema: { type: 'string' },
      }));
      paths[templatePath][method] = {
        summary: `${method.toUpperCase()} ${templatePath}`,
        operationId: `${method}_${templatePath.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '') || 'root'}`,
        ...(pathParams.length > 0 ? { parameters: pathParams } : {}),
        responses: {},
      };
    }

    const op = paths[templatePath][method];
    // Merge query parameters (deduplicated)
    op.parameters = op.parameters || [];
    const seenParams = new Set(op.parameters.map((p) => `${p.in}:${p.name}`));
    for (const q of parts.query) {
      const key = `query:${q.key}`;
      if (!seenParams.has(key)) {
        seenParams.add(key);
        op.parameters.push({
          name: q.key,
          in: 'query',
          required: false,
          schema: { type: 'string', example: q.value },
        });
      }
    }
    if (op.parameters.length === 0) delete op.parameters;

    // Infer requestBody schema for mutating payloads
    if (d.requestBody !== null && d.requestBody !== undefined && !op.requestBody) {
      const isJson = typeof d.requestBody !== 'string';
      op.requestBody = {
        required: true,
        content: {
          [isJson ? 'application/json' : 'text/plain']: {
            schema: inferJsonSchema(d.requestBody),
          },
        },
      };
    }

    // Record every observed status code
    const statusKey = Number(d.status || 0) > 0 ? String(Number(d.status)) : 'default';
    if (!op.responses[statusKey]) {
      const respObj = {
        description: d.statusText || (statusKey === 'default' ? 'Network error or captured input' : `Captured HTTP ${statusKey}`),
      };
      if (d.responseBody !== null && d.responseBody !== undefined) {
        const isJson = typeof d.responseBody !== 'string';
        respObj.content = {
          [isJson ? 'application/json' : 'text/plain']: {
            schema: inferJsonSchema(d.responseBody),
          },
        };
      }
      op.responses[statusKey] = respObj;
    }

    if (usesBearer && !op.security) {
      op.security = [{ bearerAuth: [] }];
    }
  }

  // Ensure every operation has at least one response object
  for (const pathObj of Object.values(paths)) {
    for (const op of Object.values(pathObj)) {
      if (Object.keys(op.responses).length === 0) {
        op.responses['200'] = { description: 'OK' };
      }
    }
  }

  const sortedPaths = {};
  for (const p of Object.keys(paths).sort()) {
    sortedPaths[p] = paths[p];
  }

  const spec = {
    openapi: OPENAPI_VERSION,
    info: {
      title: `${capsule?.title || capsule?.id || 'Captured API'} (OpenAPI Stub)`,
      version: '1.0.0',
      description: `Inferred from repro-capsule "${capsule?.id || 'unknown'}" (SHA-256: ${capsule?.integrity?.sha256 || 'unverified'}). Secrets and PII were redacted before export.`,
    },
    servers: [...serverSet].map((url) => ({ url })),
    paths: sortedPaths,
  };

  if (usesBearer) {
    spec.components = {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
        },
      },
    };
  }

  return spec;
}
