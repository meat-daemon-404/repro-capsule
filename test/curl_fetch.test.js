import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  generateFetchScript,
  importCurlScript,
  importFetchSnippet,
  parseCurlCommands,
  parseFetchCalls,
} from '../src/core/curl_fetch.js';
import { getDemoById, loadCapsule, verifyCapsule } from '../src/core/capsule.js';
import { generateReproTicket } from '../src/core/mcp_export.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

test('parseCurlCommands parses multiline bash curl with -X, -H, -d, -b, and -u', () => {
  const script = `
    # Reproduce checkout bug
    curl -X POST "https://shop.local/api/v2/checkout?api_key=querySecret99" \\
      -H 'Content-Type: application/json' \\
      -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig123456789' \\
      -b "session=sess_abc123" \\
      -d '{"cartId":"c1","total":13800}'

    curl -u admin:hunter2pass https://shop.local/api/admin/audit
  `;
  const cmds = parseCurlCommands(script);
  assert.equal(cmds.length, 2);
  assert.equal(cmds[0].method, 'POST');
  assert.equal(cmds[0].url, '/api/v2/checkout?api_key=querySecret99');
  assert.equal(cmds[0].body.cartId, 'c1');
  assert.equal(cmds[0].headers.cookie, 'session=sess_abc123');
  assert.equal(cmds[1].method, 'GET');
  assert.ok(cmds[1].headers.authorization.startsWith('Basic '));
});

test('parseCurlCommands supports -G query appending and --json', () => {
  const cmds = parseCurlCommands(`
    curl -G -d "q=hello" -d "page=2" https://api.local/search
    curl --json '{"ok":true}' https://api.local/ping
  `);
  assert.equal(cmds[0].method, 'GET');
  assert.equal(cmds[0].url, '/search?q=hello&page=2');
  assert.equal(cmds[1].method, 'POST');
  assert.equal(cmds[1].headers['content-type'], 'application/json');
  assert.deepEqual(cmds[1].body, { ok: true });
});

test('importCurlScript redacts secrets and produces a SHA-256 verified capsule', () => {
  const { capsule, importedCount } = importCurlScript(
    `curl -X POST https://api.local/login -H "Authorization: Bearer superSecretBearerToken99" -d '{"password":"my-password-123"}'`
  );
  assert.equal(importedCount, 1);
  assert.equal(verifyCapsule(capsule).valid, true);
  const raw = JSON.stringify(capsule);
  assert.ok(!raw.includes('superSecretBearerToken99'));
  assert.ok(!raw.includes('my-password-123'));
  assert.ok(capsule.redaction.count >= 2);
});

test('importCurlScript throws on empty/invalid input', () => {
  assert.throws(() => importCurlScript('# just a comment'), /No valid curl commands/);
});

test('parseFetchCalls extracts URL, method, headers, and JSON.stringify body without eval', () => {
  const snippet = `
    await fetch('https://api.local/v1/orders', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer sk-proj-secret1234567890abcdef'
      },
      body: JSON.stringify({ orderId: 42, note: 'retry' })
    });
    fetch('https://api.local/v1/health');
  `;
  const calls = parseFetchCalls(snippet);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].headers['content-type'], 'application/json');
  assert.equal(calls[0].body.orderId, 42);
  assert.equal(calls[1].method, 'GET');
  assert.equal(calls[1].url, '/v1/health');
});

test('importFetchSnippet redacts secrets and seals capsule', () => {
  const { capsule, importedCount } = importFetchSnippet(
    `fetch('https://api.local/secret?token=fetchTok99999', { method: 'DELETE', headers: { Authorization: 'Bearer abcdefghijklmnop' } })`
  );
  assert.equal(importedCount, 1);
  assert.equal(verifyCapsule(capsule).valid, true);
  assert.ok(!JSON.stringify(capsule).includes('fetchTok99999'));
  assert.ok(!JSON.stringify(capsule).includes('abcdefghijklmnop'));
});

test('generateFetchScript and export format=fetch produce runnable syntax-clean JS', () => {
  const demo = getDemoById('checkout-500-race');
  const script = generateFetchScript(demo);
  assert.ok(script.includes('await fetch('));
  assert.ok(script.includes('/api/v2/checkout/charge'));
  assert.ok(!script.includes('demoSignatureValue99'));
  assert.equal(generateReproTicket(demo, { format: 'fetch' }), script);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-fetch-syntax-'));
  try {
    const f = path.join(tmp, 'replay.mjs');
    fs.writeFileSync(f, script, 'utf8');
    const chk = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
    assert.equal(chk.status, 0, chk.stderr);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI import-curl and import-fetch produce verified capsule files', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-cf-cli-'));
  try {
    const curlFile = path.join(tmp, 'req.sh');
    const fetchFile = path.join(tmp, 'req.js');
    const out1 = path.join(tmp, 'c1.capsule.json');
    const out2 = path.join(tmp, 'c2.capsule.json');
    fs.writeFileSync(curlFile, 'curl -X POST https://example.com/a -d \'{"x":1}\'\n', 'utf8');
    fs.writeFileSync(fetchFile, 'fetch("https://example.com/b", { method: "PUT" });\n', 'utf8');

    const r1 = spawnSync(process.execPath, [CLI_PATH, 'import-curl', curlFile, '--out', out1, '--id', 'curl-cli'], { encoding: 'utf8' });
    assert.equal(r1.status, 0, r1.stderr);
    assert.equal(verifyCapsule(loadCapsule(out1)).valid, true);

    const r2 = spawnSync(process.execPath, [CLI_PATH, 'import-fetch', fetchFile, '--out', out2, '--id', 'fetch-cli'], { encoding: 'utf8' });
    assert.equal(r2.status, 0, r2.stderr);
    assert.equal(verifyCapsule(loadCapsule(out2)).valid, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('parseCurlCommands preserves escaped double quotes and ignores shell comments/exports', () => {
  const cmds = parseCurlCommands(`
    export API_BASE=https://api.local
    # ignored comment
    curl --request PATCH --url "https://api.local/v1/item" -H "X-Note: hello \\"world\\"" --data-raw '{"k":"v"}'
  `);
  assert.equal(cmds.length, 1);
  assert.equal(cmds[0].method, 'PATCH');
  assert.equal(cmds[0].headers['x-note'], 'hello "world"');
  assert.deepEqual(cmds[0].body, { k: 'v' });
});

test('importFetchSnippet throws on snippets without fetch calls and handles template URLs', () => {
  assert.throws(() => importFetchSnippet('const x = 1 + 2;'), /No valid fetch\(\) calls/);
  const calls = parseFetchCalls("fetch(`https://api.local/v2/items?sort=asc`, { method: 'GET' });");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/v2/items?sort=asc');
});
