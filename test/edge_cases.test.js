import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { RingBuffer } from '../src/core/ring_buffer.js';
import { redactDeep, redactString } from '../src/core/redactor.js';
import {
  CAPSULE_FORMAT,
  canonicalStringify,
  freezeCapsule,
  loadCapsule,
  loadCapsulesFromDir,
  saveCapsule,
  verifyCapsule,
} from '../src/core/capsule.js';
import { filterCapsuleEvents, generateReproTicket, handleJsonRpcRequest, createMcpHandlers } from '../src/core/mcp_export.js';
import { createServer } from '../src/server.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

function rawRequest(baseUrl, rawPath) {
  return new Promise((resolve, reject) => {
    const u = new URL(baseUrl);
    const req = http.request({ host: u.hostname, port: u.port, path: rawPath, method: 'GET' }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c.toString('utf8'); });
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('canonicalStringify preserves Date ISO values instead of empty objects', () => {
  const d = new Date('2026-12-30T01:02:03.456Z');
  assert.equal(canonicalStringify({ ts: d }), '{"ts":"2026-12-30T01:02:03.456Z"}');
  assert.notEqual(canonicalStringify({ ts: d }), canonicalStringify({ ts: {} }));
  assert.equal(canonicalStringify({ bad: new Date('invalid') }), '{"bad":null}');
});

test('saveCapsule and loadCapsulesFromDir handle non-ASCII paths and skip corrupted files', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-unicode-中文-'));
  try {
    const nested = path.join(tmpRoot, '快照目录');
    const file = path.join(nested, '故障-测试.capsule.json');
    const cap = freezeCapsule([], { id: 'empty-unicode', title: '空快照测试 中文标题' });
    const saved = saveCapsule(cap, file);
    assert.ok(fs.existsSync(saved));

    // Add corrupted/truncated JSON and invalid capsule shape in same folder
    fs.writeFileSync(path.join(nested, 'corrupt.capsule.json'), '{"id":"broken', 'utf8');
    fs.writeFileSync(path.join(nested, 'bad-shape.capsule.json'), '{"id":"x","events":"nope"}', 'utf8');

    const loaded = loadCapsule(file);
    assert.equal(loaded.title, '空快照测试 中文标题');
    assert.equal(verifyCapsule(loaded).valid, true);

    const list = loadCapsulesFromDir(nested);
    assert.equal(list.length, 1);
    assert.equal(list[0].capsule.id, 'empty-unicode');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('verifyCapsule rejects corrupted shapes, bad algorithms, and malformed digests', () => {
  assert.equal(verifyCapsule(null).valid, false);
  assert.equal(verifyCapsule([]).valid, false);
  assert.equal(verifyCapsule({ format: CAPSULE_FORMAT, events: 'not-array' }).valid, false);
  assert.equal(verifyCapsule({ format: CAPSULE_FORMAT, events: [], integrity: { algorithm: 'md5', sha256: 'abc' } }).valid, false);
  assert.equal(verifyCapsule({ format: CAPSULE_FORMAT, events: [], integrity: { algorithm: 'sha256', sha256: 'not-hex', eventCount: 0 } }).valid, false);
});

test('empty capsule exports cleanly across markdown, playwright, and curl', () => {
  const empty = freezeCapsule([], { id: 'empty-cap', title: 'Empty Window' });
  assert.equal(verifyCapsule(empty).valid, true);
  assert.ok(generateReproTicket(empty, { format: 'markdown' }).includes('# Bug Report: Empty Window'));
  assert.ok(generateReproTicket(empty, { format: 'playwright' }).includes('toHaveLength(0)'));
  assert.ok(generateReproTicket(empty, { format: 'curl' }).includes('No failed or mutating HTTP requests'));
});

test('RingBuffer safely handles circular data mixed with functions', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 50_000 });
  const payload = { label: 'mixed', fn: () => 'hello' };
  payload.self = payload;
  const direct = rb.push({ type: 'note', summary: 'direct circular', data: payload, ts: 50_000 });
  assert.ok(direct !== null);
  assert.equal(direct.data.fn, '[function]');
  assert.equal(direct.data.self, '[Circular]');

  const logged = rb.log('info', 'circular with fn', payload, 50_001);
  assert.ok(logged !== null);
  assert.equal(logged.data.fn, '[function]');
  assert.equal(logged.data.self.self, '[Circular]');
});

test('redactor handles set-cookie arrays, non-ASCII payloads, and unclosed private key markers fast', () => {
  const res = redactDeep({
    headers: { 'set-cookie': ['sid=secret1; HttpOnly', 'prefs=dark'] },
    note: '用户密码 password="中文密码123" 与普通文本',
    unclosed: `${'-----BEGIN PRIVATE KEY-----\n'.repeat(200)}no-end-marker`,
  });
  assert.equal(res.value.headers['set-cookie'], '[REDACTED:set-cookie]');
  assert.ok(!JSON.stringify(res.value).includes('secret1'));
  assert.ok(!JSON.stringify(res.value).includes('中文密码123'));
  assert.ok(res.value.note.includes('普通文本'));

  // Fast path without END marker
  assert.ok(redactString('no key here').includes('no key here'));
});

test('MCP handles null arguments and malformed events safely', () => {
  const badCap = { id: 'bad-events', events: [null, { seq: 1, ts: 1, type: 'note', severity: 'info', summary: 'ok', data: {} }] };
  const filtered = filterCapsuleEvents(badCap, { search: 'ok' });
  assert.equal(filtered.total, 1);

  const handlers = createMcpHandlers(() => [badCap]);
  const rpc = handleJsonRpcRequest(
    { jsonrpc: '2.0', id: 99, method: 'tools/call', params: { name: 'list_capsules', arguments: null } },
    handlers
  );
  assert.equal(rpc.result.structuredContent.count, 1);
});

test('HTTP server returns 400 on malformed percent-encoding and null bytes without crashing', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-srv-'));
  const { server } = createServer({ capsuleDir: tmpDir, includeDemos: true });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const badPct = await rawRequest(baseUrl, '/%E0%A4%A');
    assert.equal(badPct.status, 400);

    const nullByte = await rawRequest(baseUrl, '/api/capsules/foo%00bar');
    assert.equal(nullByte.status, 400);

    // Server still healthy after malformed requests
    const health = await fetch(`${baseUrl}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);

    // Persist capsule with traversal-like id safely inside capsuleDir
    const tricky = freezeCapsule([], { id: '../escape..id', title: 'Tricky ID' });
    const imp = await fetch(`${baseUrl}/api/capsules/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(tricky),
    });
    assert.equal(imp.status, 201);
    const files = fs.readdirSync(tmpDir);
    assert.equal(files.length, 1);
    assert.ok(!files[0].includes('..'));
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI rejects corrupt verify input, invalid export format, and invalid port cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-cli-'));
  try {
    const badJson = path.join(tmpDir, 'broken.capsule.json');
    fs.writeFileSync(badJson, '{not valid json', 'utf8');

    const v = spawnSync(process.execPath, [CLI_PATH, 'verify', badJson], { encoding: 'utf8' });
    assert.equal(v.status, 1);
    assert.ok(v.stderr.includes('Failed to read or parse capsule'));

    const e = spawnSync(process.execPath, [CLI_PATH, 'export', 'checkout-500-race', '--format', 'xml'], { encoding: 'utf8' });
    assert.equal(e.status, 1);
    assert.ok(e.stderr.includes('Unsupported --format'));

    const p = spawnSync(process.execPath, [CLI_PATH, 'serve', '--port', 'notaport'], { encoding: 'utf8' });
    assert.equal(p.status, 1);
    assert.ok(p.stderr.includes('Invalid --port'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
