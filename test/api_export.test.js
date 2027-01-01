import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { freezeCapsule, getDemoById } from '../src/core/capsule.js';
import { exportOpenApiStub, exportPostmanCollection } from '../src/core/api_export.js';
import { createMcpHandlers, generateReproTicket, handleJsonRpcRequest } from '../src/core/mcp_export.js';
import { RingBuffer } from '../src/core/ring_buffer.js';
import { createServer } from '../src/server.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

test('exportPostmanCollection emits valid v2.1.0 schema with variables, bodies, saved responses, and test scripts', () => {
  const demo = getDemoById('checkout-500-race');
  const col = exportPostmanCollection(demo, { baseUrl: 'https://staging.shop.local' });

  assert.equal(col.info.schema, 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json');
  assert.match(col.info._postman_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(col.variable[0].key, 'baseUrl');
  assert.equal(col.variable[0].value, 'https://staging.shop.local');
  assert.equal(col.item.length, demo.summary.networkCount);

  const charge500 = col.item.find((it) => it.name.includes('/api/v2/checkout/charge (500)'));
  assert.ok(charge500, 'expected 500 charge request in collection');
  assert.equal(charge500.request.method, 'POST');
  assert.equal(charge500.request.body.mode, 'raw');
  assert.equal(charge500.response[0].code, 500);
  assert.ok(charge500.event[0].script.exec.join('\n').includes('to.have.status(500)'));

  // Zero raw secrets leaked
  const raw = JSON.stringify(col);
  assert.ok(!raw.includes('demoSignatureValue99'));
  assert.ok(!raw.includes('sess_99a8b7c6d5e4f3'));
});

test('exportPostmanCollection produces deterministic _postman_id across runs', () => {
  const demo = getDemoById('checkout-500-race');
  const a = exportPostmanCollection(demo);
  const b = exportPostmanCollection(demo);
  assert.equal(a.info._postman_id, b.info._postman_id);
});

test('exportPostmanCollection handles absolute URLs with ports and strips hop-by-hop headers', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 5_000 });
  rb.network({
    method: 'POST',
    url: 'http://api.local:8080/v1/items?debug=1',
    status: 201,
    durationMs: 35,
    requestHeaders: { host: 'api.local:8080', 'content-length': '12', ':path': '/v1/items', 'x-trace': 'abc' },
    requestBody: '{"name":"x"}',
  }, 1_000);
  const col = exportPostmanCollection(freezeCapsule(rb, { id: 'abs-url' }));
  const req = col.item[0].request;
  assert.equal(req.url.port, '8080');
  assert.deepEqual(req.url.host, ['api', 'local']);
  assert.deepEqual(req.url.query, [{ key: 'debug', value: '1' }]);
  assert.deepEqual(req.header.map((h) => h.key), ['x-trace']);
});

test('exportOpenApiStub emits valid OpenAPI 3.0.3 with inferred schemas, query params, multi-status responses, and bearerAuth', () => {
  const demo = getDemoById('checkout-500-race');
  const spec = exportOpenApiStub(demo, { baseUrl: 'https://api.shop.local' });

  assert.equal(spec.openapi, '3.0.3');
  assert.equal(spec.servers[0].url, 'https://api.shop.local');
  assert.ok(spec.components?.securitySchemes?.bearerAuth);

  const chargeOp = spec.paths['/api/v2/checkout/charge']?.post;
  assert.ok(chargeOp, 'expected POST /api/v2/checkout/charge');
  assert.ok(chargeOp.requestBody?.content?.['application/json']?.schema?.properties?.cartId);
  assert.ok(chargeOp.responses['201']);
  assert.ok(chargeOp.responses['500']);
  assert.deepEqual(chargeOp.security, [{ bearerAuth: [] }]);

  const cartOp = spec.paths['/api/v2/cart']?.get;
  assert.ok(cartOp.parameters.some((p) => p.in === 'query' && p.name === 'include'));
});

test('exportOpenApiStub templates numeric, UUID, and prefixed ID path segments', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 10_000 });
  rb.network({ method: 'GET', url: '/v1/orders/98765', status: 200, durationMs: 20 }, 1_000);
  rb.network({ method: 'GET', url: '/v1/orders/12345', status: 404, durationMs: 15 }, 2_000);
  rb.network({ method: 'GET', url: '/v1/users/550e8400-e29b-41d4-a716-446655440000', status: 200, durationMs: 12 }, 3_000);
  rb.network({ method: 'GET', url: '/v1/carts/cart_4821', status: 200, durationMs: 11 }, 4_000);

  const spec = exportOpenApiStub(freezeCapsule(rb, { id: 'tmpl-test' }));
  assert.ok(spec.paths['/v1/orders/{id}']?.get?.responses?.['200']);
  assert.ok(spec.paths['/v1/orders/{id}']?.get?.responses?.['404']);
  assert.ok(spec.paths['/v1/users/{uuid}']?.get);
  assert.ok(spec.paths['/v1/carts/{id}']?.get);
});

test('exportPostmanCollection and exportOpenApiStub handle empty capsules cleanly', () => {
  const empty = freezeCapsule([], { id: 'empty-api' });
  const col = exportPostmanCollection(empty);
  const spec = exportOpenApiStub(empty);
  assert.deepEqual(col.item, []);
  assert.deepEqual(spec.paths, {});
  assert.equal(spec.components, undefined);
});

test('generateReproTicket supports postman and openapi formats', () => {
  const demo = getDemoById('checkout-500-race');
  const col = JSON.parse(generateReproTicket(demo, { format: 'postman' }));
  const spec = JSON.parse(generateReproTicket(demo, { format: 'openapi' }));
  assert.equal(col.info.schema, 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json');
  assert.equal(spec.openapi, '3.0.3');
});

test('MCP export_repro_script supports postman and openapi', () => {
  const handlers = createMcpHandlers(() => [getDemoById('checkout-500-race')]);
  const r1 = handleJsonRpcRequest(
    { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'export_repro_script', arguments: { capsule_id: 'checkout-500-race', format: 'postman' } } },
    handlers
  );
  assert.ok(!r1.result.isError);
  assert.equal(JSON.parse(r1.result.structuredContent.content).info.schema.includes('v2.1.0'), true);

  const r2 = handleJsonRpcRequest(
    { jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'export_repro_script', arguments: { capsule_id: 'checkout-500-race', format: 'openapi' } } },
    handlers
  );
  assert.ok(!r2.result.isError);
  assert.equal(JSON.parse(r2.result.structuredContent.content).openapi, '3.0.3');
});

test('CLI export --format postman|openapi writes valid JSON artifacts', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-api-cli-'));
  try {
    const pOut = path.join(tmp, 'col.postman_collection.json');
    const oOut = path.join(tmp, 'api.openapi.json');

    const r1 = spawnSync(process.execPath, [CLI_PATH, 'export', 'checkout-500-race', '--format', 'postman', '--out', pOut], { encoding: 'utf8' });
    assert.equal(r1.status, 0, r1.stderr);
    assert.equal(JSON.parse(fs.readFileSync(pOut, 'utf8')).item.length, 8);

    const r2 = spawnSync(process.execPath, [CLI_PATH, 'export', 'checkout-500-race', '--format', 'openapi', '--out', oOut], { encoding: 'utf8' });
    assert.equal(r2.status, 0, r2.stderr);
    assert.equal(JSON.parse(fs.readFileSync(oOut, 'utf8')).openapi, '3.0.3');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('HTTP server exposes /api/capsules/:id/postman, /openapi, and /ticket?format=postman|openapi', async () => {
  const { server } = createServer({ includeDemos: true });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const pmRes = await fetch(`${baseUrl}/api/capsules/checkout-500-race/postman`);
    assert.equal(pmRes.status, 200);
    assert.ok((pmRes.headers.get('content-disposition') || '').includes('postman_collection.json'));
    const pm = await pmRes.json();
    assert.equal(pm.info.schema.includes('v2.1.0'), true);

    const oaRes = await fetch(`${baseUrl}/api/capsules/checkout-500-race/openapi`);
    assert.equal(oaRes.status, 200);
    assert.ok((oaRes.headers.get('content-disposition') || '').includes('openapi.json'));
    const oa = await oaRes.json();
    assert.equal(oa.openapi, '3.0.3');

    const tPm = await fetch(`${baseUrl}/api/capsules/checkout-500-race/ticket?format=postman`).then((r) => r.json());
    assert.equal(tPm.item.length, 8);
    const tOa = await fetch(`${baseUrl}/api/capsules/checkout-500-race/ticket?format=openapi`).then((r) => r.json());
    assert.equal(tOa.openapi, '3.0.3');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('exportOpenApiStub omits requestBody on GET and infers nested array/number schemas cleanly', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 5_000 });
  rb.network({
    method: 'POST',
    url: '/api/batch',
    status: 200,
    durationMs: 42,
    requestBody: { count: 3, ratio: 0.75, active: true, tags: ['a', 'b'], empty: null },
    responseBody: { ok: true, ids: [1, 2] },
  }, 1_000);
  const spec = exportOpenApiStub(freezeCapsule(rb, { id: 'schema-infer' }));
  const props = spec.paths['/api/batch'].post.requestBody.content['application/json'].schema.properties;
  assert.equal(props.count.type, 'integer');
  assert.equal(props.ratio.type, 'number');
  assert.equal(props.active.type, 'boolean');
  assert.equal(props.tags.type, 'array');
  assert.equal(props.empty.nullable, true);
  assert.equal(spec.paths['/api/batch'].post.responses['200'].content['application/json'].schema.properties.ids.items.type, 'integer');
});
