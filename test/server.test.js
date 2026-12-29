import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer } from '../src/server.js';
import { freezeCapsule } from '../src/core/capsule.js';

function startTestServer() {
  return new Promise((resolve) => {
    const { server } = createServer({ includeDemos: true });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function rawGet(baseUrl, rawPath) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(baseUrl);
    const req = http.request(
      { host: parsed.hostname, port: parsed.port, path: rawPath, method: 'GET' },
      (res) => {
        let body = '';
        res.on('data', (c) => { body += c.toString('utf8'); });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

test('HTTP server exposes REST API, static Warp UI, CSP, import, and traversal protection', async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    // Health
    const health = await fetch(`${baseUrl}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.capsuleCount, 2);

    // Static HTML + strict zero-CDN CSP
    const indexRes = await fetch(`${baseUrl}/`);
    assert.equal(indexRes.status, 200);
    const csp = indexRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("default-src 'self'"));
    const html = await indexRes.text();
    assert.ok(html.includes('repro-capsule'));
    assert.ok(!html.includes('https://fonts.googleapis.com'));

    // Capsule list & detail
    const list = await fetch(`${baseUrl}/api/capsules`).then((r) => r.json());
    assert.equal(list.capsules.length, 2);
    assert.equal(list.capsules[0].id, 'checkout-500-race');
    assert.equal(list.capsules[0].integrity.valid, true);

    const detail = await fetch(`${baseUrl}/api/capsules/checkout-500-race`).then((r) => r.json());
    assert.equal(detail.id, 'checkout-500-race');

    // Verify endpoint
    const verify = await fetch(`${baseUrl}/api/capsules/checkout-500-race/verify`).then((r) => r.json());
    assert.equal(verify.valid, true);

    // Export attachment
    const exp = await fetch(`${baseUrl}/api/capsules/checkout-500-race/export`);
    assert.equal(exp.status, 200);
    assert.ok((exp.headers.get('content-disposition') || '').includes('checkout-500-race.capsule.json'));

    // Ticket generation
    const md = await fetch(`${baseUrl}/api/capsules/checkout-500-race/ticket?format=markdown`).then((r) => r.text());
    assert.ok(md.includes('# Bug Report:'));
    const badFmt = await fetch(`${baseUrl}/api/capsules/checkout-500-race/ticket?format=xml`);
    assert.equal(badFmt.status, 400);

    // Filtered events
    const filtered = await fetch(`${baseUrl}/api/capsules/checkout-500-race/events?type=network&statusMin=500`).then((r) => r.json());
    assert.equal(filtered.total, 1);

    // MCP tools list
    const mcp = await fetch(`${baseUrl}/api/mcp/tools`).then((r) => r.json());
    assert.equal(mcp.tools.length, 4);

    // Import new capsule via POST
    const custom = freezeCapsule(
      [{ seq: 1, ts: 1_700_000_000_000, type: 'error', severity: 'error', summary: 'Imported crash', data: {} }],
      { id: 'imported-demo', title: 'Imported Crash' }
    );
    const impRes = await fetch(`${baseUrl}/api/capsules/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(custom),
    });
    assert.equal(impRes.status, 201);
    const impJson = await impRes.json();
    assert.equal(impJson.verification.valid, true);
    assert.equal(impJson.capsule.id, 'imported-demo');

    // Path traversal blocked
    const trav = await rawGet(baseUrl, '/..%2fpackage.json');
    assert.ok(trav.status === 403 || trav.status === 404);

    // Unknown capsule -> 404
    const notFound = await fetch(`${baseUrl}/api/capsules/does-not-exist`);
    assert.equal(notFound.status, 404);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
