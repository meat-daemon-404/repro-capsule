/**
 * Zero-dependency local forensic viewer server and REST API.
 * Serves the Warp-styled dark UI from `public/` (no external CDNs) and
 * exposes capsule listing, integrity verification, event filtering,
 * ticket/repro export, and bundle import endpoints.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  getBuiltinDemos,
  loadCapsulesFromDir,
  saveCapsule,
  verifyCapsule,
  CAPSULE_FORMAT,
} from './core/capsule.js';
import {
  MCP_TOOLS,
  filterCapsuleEvents,
  generateReproTicket,
} from './core/mcp_export.js';
import { diffCapsulesHttp, renderReplayDiffHtml } from './core/replay_diff.js';
import { exportOpenApiStub, exportPostmanCollection } from './core/api_export.js';
import { extractGraphqlOperations, generatePlaywrightMockScript } from './core/graphql_mock.js';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_PUBLIC_DIR = path.resolve(MODULE_DIR, '..', 'public');
const MAX_BODY_BYTES = 10 * 1024 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
};

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(text);
}

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body exceeds 10MB limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(JSON.parse(text));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function summarizeForList(capsule, source = 'demo') {
  const verification = verifyCapsule(capsule);
  return {
    id: capsule.id,
    title: capsule.title,
    description: capsule.description,
    createdAt: capsule.createdAt,
    windowMs: capsule.windowMs,
    source,
    app: capsule.environment?.app || 'local-app',
    route: capsule.environment?.route || '/',
    branch: capsule.git?.branch || 'unknown',
    dirtyFileCount: Array.isArray(capsule.git?.modifiedFiles) ? capsule.git.modifiedFiles.length : 0,
    durationMs: capsule.summary?.durationMs || 0,
    eventCount: capsule.summary?.eventCount || capsule.events?.length || 0,
    errorCount: capsule.summary?.errorCount || 0,
    failedRequests: capsule.summary?.failedRequests || 0,
    frameCount: capsule.summary?.frameCount || 0,
    redactionCount: capsule.redaction?.count || 0,
    integrity: {
      valid: verification.valid,
      sha256: capsule.integrity?.sha256 || '',
      reason: verification.reason,
    },
  };
}

export function createRegistry({ capsuleDir = null, includeDemos = true } = {}) {
  const entries = new Map();

  if (includeDemos) {
    for (const demo of getBuiltinDemos()) {
      entries.set(demo.id, { capsule: demo, source: 'demo' });
    }
  }

  if (capsuleDir) {
    for (const item of loadCapsulesFromDir(capsuleDir)) {
      entries.set(item.capsule.id, {
        capsule: item.capsule,
        source: 'disk',
        filePath: item.filePath,
      });
    }
  }

  return {
    list() {
      return [...entries.values()].map((e) => e.capsule);
    },
    listSummaries() {
      return [...entries.values()].map((e) => summarizeForList(e.capsule, e.source));
    },
    get(id) {
      return entries.get(id)?.capsule || null;
    },
    add(capsule, { persist = false } = {}) {
      if (!capsule || typeof capsule !== 'object' || !capsule.id || !Array.isArray(capsule.events)) {
        throw new Error('Invalid capsule object: expected id and events array');
      }
      if (capsule.format && capsule.format !== CAPSULE_FORMAT) {
        throw new Error(`Unsupported capsule format: ${capsule.format}`);
      }
      let filePath = null;
      if (persist && capsuleDir) {
        const safeId = String(capsule.id)
          .replace(/[^a-zA-Z0-9._-]/g, '-')
          .replace(/\.{2,}/g, '-')
          .replace(/^[.-]+/, '') || 'capsule';
        filePath = saveCapsule(capsule, path.join(capsuleDir, `${safeId}.capsule.json`));
      }
      entries.set(capsule.id, { capsule, source: filePath ? 'disk' : 'imported', filePath });
      return summarizeForList(capsule, filePath ? 'disk' : 'imported');
    },
  };
}

export function createServer({
  capsuleDir = null,
  includeDemos = true,
  publicDir = DEFAULT_PUBLIC_DIR,
} = {}) {
  const registry = createRegistry({ capsuleDir, includeDemos });
  const resolvedPublic = path.resolve(publicDir);

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res);

    let url;
    let pathname;
    try {
      url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      pathname = decodeURIComponent(url.pathname);
    } catch {
      sendJson(res, 400, { error: 'Malformed request URL or percent-encoding' });
      return;
    }

    if (pathname.includes('\0')) {
      sendJson(res, 400, { error: 'Invalid path character' });
      return;
    }

    const method = (req.method || 'GET').toUpperCase();

    try {
      // ── REST API ───────────────────────────────────────────────────────────
      if (pathname === '/api/health' && method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          service: 'repro-capsule',
          version: '1.0.0',
          capsuleCount: registry.list().length,
        });
        return;
      }

      if (pathname === '/api/mcp/tools' && method === 'GET') {
        sendJson(res, 200, { tools: MCP_TOOLS });
        return;
      }

      if (pathname === '/api/capsules' && method === 'GET') {
        sendJson(res, 200, { capsules: registry.listSummaries() });
        return;
      }

      if (pathname === '/api/capsules/import' && method === 'POST') {
        const body = await readJsonBody(req);
        const verification = verifyCapsule(body);
        if (!body || !body.id || !Array.isArray(body.events)) {
          sendJson(res, 400, { error: 'Invalid capsule JSON: missing id or events[]' });
          return;
        }
        const summary = registry.add(body, { persist: Boolean(capsuleDir) });
        sendJson(res, 201, { capsule: summary, verification });
        return;
      }

      const diffMatch = pathname.match(/^\/api\/capsules\/([^/]+)\/diff\/([^/]+)$/);
      if (diffMatch && method === 'GET') {
        const baseCap = registry.get(diffMatch[1]);
        const candCap = registry.get(diffMatch[2]);
        if (!baseCap || !candCap) {
          sendJson(res, 404, { error: 'One or both capsules not found for diff.' });
          return;
        }
        const format = (url.searchParams.get('format') || 'json').toLowerCase();
        const diff = diffCapsulesHttp(baseCap, candCap);
        if (format === 'html') {
          sendText(res, 200, renderReplayDiffHtml(diff), 'text/html; charset=utf-8', {
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;",
          });
          return;
        }
        sendJson(res, 200, diff);
        return;
      }

      const capsuleMatch = pathname.match(/^\/api\/capsules\/([^/]+)(?:\/(verify|export|ticket|events|postman|openapi|playwright-mock|graphql))?$/);
      if (capsuleMatch && method === 'GET') {
        const id = capsuleMatch[1];
        const sub = capsuleMatch[2] || '';
        const capsule = registry.get(id);
        if (!capsule) {
          sendJson(res, 404, { error: `Capsule not found: ${id}` });
          return;
        }

        if (!sub) {
          sendJson(res, 200, capsule);
          return;
        }

        if (sub === 'verify') {
          sendJson(res, 200, { id: capsule.id, ...verifyCapsule(capsule) });
          return;
        }

        if (sub === 'playwright-mock') {
          const safeName = `${String(capsule.id).replace(/[^a-zA-Z0-9._-]/g, '-')}.mock.spec.mjs`;
          const script = generatePlaywrightMockScript(capsule, {
            baseUrl: url.searchParams.get('baseUrl') || 'http://localhost:3000',
          });
          sendText(res, 200, script, 'application/javascript; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${safeName}"`,
          });
          return;
        }

        if (sub === 'graphql') {
          sendJson(res, 200, extractGraphqlOperations(capsule, {
            includePii: url.searchParams.get('includePii') === 'true',
          }));
          return;
        }

        if (sub === 'postman') {
          const safeName = `${String(capsule.id).replace(/[^a-zA-Z0-9._-]/g, '-')}.postman_collection.json`;
          const col = exportPostmanCollection(capsule, {
            baseUrl: url.searchParams.get('baseUrl') || 'http://localhost:3000',
          });
          sendText(res, 200, `${JSON.stringify(col, null, 2)}\n`, 'application/json; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${safeName}"`,
          });
          return;
        }

        if (sub === 'openapi') {
          const safeName = `${String(capsule.id).replace(/[^a-zA-Z0-9._-]/g, '-')}.openapi.json`;
          const spec = exportOpenApiStub(capsule, {
            baseUrl: url.searchParams.get('baseUrl') || 'http://localhost:3000',
          });
          sendText(res, 200, `${JSON.stringify(spec, null, 2)}\n`, 'application/json; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${safeName}"`,
          });
          return;
        }

        if (sub === 'export') {
          const safeName = `${String(capsule.id).replace(/[^a-zA-Z0-9._-]/g, '-')}.capsule.json`;
          sendText(res, 200, `${JSON.stringify(capsule, null, 2)}\n`, 'application/json; charset=utf-8', {
            'Content-Disposition': `attachment; filename="${safeName}"`,
          });
          return;
        }

        if (sub === 'ticket') {
          const format = (url.searchParams.get('format') || 'markdown').toLowerCase();
          if (!['markdown', 'playwright', 'playwright-mock', 'curl', 'fetch', 'postman', 'openapi', 'graphql'].includes(format)) {
            sendJson(res, 400, { error: `Unsupported format: ${format}` });
            return;
          }
          const content = generateReproTicket(capsule, {
            format,
            baseUrl: url.searchParams.get('baseUrl') || 'http://localhost:3000',
          });
          const mime = format === 'markdown'
            ? 'text/markdown; charset=utf-8'
            : (format === 'postman' || format === 'openapi' || format === 'graphql')
              ? 'application/json; charset=utf-8'
              : 'text/plain; charset=utf-8';
          sendText(res, 200, content, mime);
          return;
        }

        if (sub === 'events') {
          const result = filterCapsuleEvents(capsule, {
            type: url.searchParams.get('type') || undefined,
            severity: url.searchParams.get('severity') || undefined,
            search: url.searchParams.get('q') || undefined,
            statusMin: url.searchParams.get('statusMin') || undefined,
            offset: url.searchParams.get('offset') || 0,
            limit: url.searchParams.get('limit') || 500,
          });
          sendJson(res, 200, result);
          return;
        }
      }

      if (pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: `Unknown API route: ${method} ${pathname}` });
        return;
      }

      // ── Static files (strictly confined to public/) ────────────────────────
      if (method !== 'GET' && method !== 'HEAD') {
        sendJson(res, 405, { error: 'Method not allowed' });
        return;
      }

      const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const candidate = path.resolve(resolvedPublic, relPath);
      if (candidate !== resolvedPublic && !candidate.startsWith(resolvedPublic + path.sep)) {
        sendJson(res, 403, { error: 'Forbidden path' });
        return;
      }

      let filePath = candidate;
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        // SPA fallback for extensionless routes
        if (!path.extname(relPath)) {
          filePath = path.join(resolvedPublic, 'index.html');
        } else {
          sendJson(res, 404, { error: 'Asset not found' });
          return;
        }
      }

      const ext = path.extname(filePath).toLowerCase();
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      const data = fs.readFileSync(filePath);
      res.writeHead(200, {
        'Content-Type': mime,
        'Cache-Control': 'no-store',
        'Content-Length': data.length,
      });
      if (method === 'HEAD') {
        res.end();
      } else {
        res.end(data);
      }
    } catch (err) {
      const code = err?.statusCode || 500;
      sendJson(res, code, { error: err?.message || 'Internal server error' });
    }
  });

  return { server, registry };
}
