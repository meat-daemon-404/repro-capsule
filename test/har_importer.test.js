import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { importHarFile, importHarObject } from '../src/core/har_importer.js';
import { loadCapsule, verifyCapsule } from '../src/core/capsule.js';
import { computeLatencyStats, generatePlaywrightScript, generateReproTicket } from '../src/core/mcp_export.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

function buildSampleHar() {
  return {
    log: {
      version: '1.2',
      creator: { name: 'Chrome DevTools', version: '134.0' },
      pages: [{ id: 'page_1', title: 'Checkout Flow' }],
      entries: [
        {
          startedDateTime: '2026-12-30T10:00:00.000Z',
          time: 42,
          _resourceType: 'stylesheet',
          request: { method: 'GET', url: 'https://shop.local/static/app.css', headers: [] },
          response: { status: 200, statusText: 'OK', headers: [], content: { mimeType: 'text/css', text: 'body{}' } },
          timings: { dns: 5, connect: 10, ssl: 5, send: 2, wait: 15, receive: 5 },
        },
        {
          startedDateTime: '2026-12-30T10:00:00.500Z',
          time: 30,
          _resourceType: 'image',
          request: { method: 'GET', url: 'https://shop.local/img/hero.png', headers: [] },
          response: { status: 200, statusText: 'OK', headers: [], content: { mimeType: 'image/png', text: 'AAAA', encoding: 'base64' } },
          timings: { wait: 25, receive: 5 },
        },
        {
          startedDateTime: '2026-12-30T10:00:01.000Z',
          time: 120,
          _resourceType: 'xhr',
          request: {
            method: 'GET',
            url: 'https://shop.local/api/v2/cart?token=secretQueryTok1234',
            headers: [
              { name: ':method', value: 'GET' },
              { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfMSJ9.harSigValue999' },
              { name: 'Cookie', value: 'session=har_sess_secret_42; theme=dark' },
            ],
          },
          response: {
            status: 200,
            statusText: 'OK',
            headers: [{ name: 'content-type', value: 'application/json' }],
            content: { mimeType: 'application/json', text: '{"items":2}' },
          },
          timings: { dns: 4, connect: 12, ssl: 6, send: 3, wait: 80, receive: 15 },
        },
        {
          startedDateTime: '2026-12-30T10:00:02.000Z',
          time: 480,
          _resourceType: 'fetch',
          request: {
            method: 'POST',
            url: 'https://shop.local/api/v2/checkout',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfMSJ9.harSigValue999' },
            ],
            postData: {
              mimeType: 'application/json',
              text: '{"cartId":"c1","password":"super-secret-password"}',
            },
          },
          response: {
            status: 500,
            statusText: 'Internal Server Error',
            headers: [{ name: 'x-request-id', value: 'req_har_500' }],
            content: { mimeType: 'application/json', text: '{"error":"db_timeout"}' },
          },
          timings: { dns: 0, connect: 0, ssl: 0, send: 5, wait: 460, receive: 15 },
        },
      ],
    },
  };
}

test('importHarObject filters static assets, redacts secrets, seals SHA-256, and synthesizes 500 errors', () => {
  const { capsule, importStats } = importHarObject(buildSampleHar(), { id: 'har-checkout-test' });
  assert.equal(verifyCapsule(capsule).valid, true);
  assert.equal(importStats.totalEntries, 4);
  assert.equal(importStats.imported, 2);
  assert.equal(importStats.skippedStatic, 2);
  assert.equal(importStats.failedRequests, 1);

  const raw = JSON.stringify(capsule);
  assert.ok(!raw.includes('harSigValue999'));
  assert.ok(!raw.includes('har_sess_secret_42'));
  assert.ok(!raw.includes('secretQueryTok1234'));
  assert.ok(!raw.includes('super-secret-password'));
  assert.ok(capsule.redaction.count >= 4);

  // HTTP/2 pseudo-headers stripped
  const netEvents = capsule.events.filter((e) => e.type === 'network');
  assert.equal(netEvents.length, 2);
  assert.equal(netEvents[0].data.requestHeaders[':method'], undefined);
  assert.equal(netEvents[1].data.responseHeaders['x-request-id'], 'req_har_500');

  // Synthesized error for HTTP 500
  const errEvents = capsule.events.filter((e) => e.type === 'error');
  assert.equal(errEvents.length, 1);
  assert.equal(errEvents[0].data.name, 'HarHttpServerError');
});

test('importHarObject supports includeStatic and rejects invalid HAR payloads', () => {
  const { importStats } = importHarObject(buildSampleHar(), { includeStatic: true });
  assert.equal(importStats.imported, 4);
  assert.equal(importStats.skippedStatic, 0);
  assert.throws(() => importHarObject({}), /missing top-level "log" object/);
});

test('computeLatencyStats and ticket/Playwright exports include P50/P95 timing summaries', () => {
  const { capsule } = importHarObject(buildSampleHar(), { id: 'har-latency-test' });
  const stats = computeLatencyStats(capsule);
  assert.equal(stats.count, 2);
  assert.equal(stats.ok2xx, 1);
  assert.equal(stats.server5xx, 1);
  assert.equal(stats.p50Ms, 120);
  assert.equal(stats.p95Ms, 480);
  assert.equal(stats.maxMs, 480);

  const md = generateReproTicket(capsule, { format: 'markdown' });
  assert.ok(md.includes('## Request Timing Summary'));
  assert.ok(md.includes('P50 120ms'));
  assert.ok(md.includes('P95 480ms'));
  assert.ok(md.includes('DNS/Conn/Wait/Recv'));

  const pw = generatePlaywrightScript(capsule);
  assert.ok(pw.includes('p50=120ms p95=480ms max=480ms'));
});

test('CLI import-har converts a .har file into a verified capsule JSON bundle', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-har-cli-'));
  try {
    const harFile = path.join(tmpDir, 'trace.har');
    const outFile = path.join(tmpDir, 'trace.capsule.json');
    fs.writeFileSync(harFile, JSON.stringify(buildSampleHar()), 'utf8');

    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'import-har', harFile, '--out', outFile, '--id', 'cli-har-01'],
      { encoding: 'utf8' }
    );
    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.stdout.includes('entries: 2/4'));
    assert.ok(fs.existsSync(outFile));

    const loaded = loadCapsule(outFile);
    assert.equal(loaded.id, 'cli-har-01');
    assert.equal(verifyCapsule(loaded).valid, true);
    assert.equal(importHarFile(harFile).importStats.imported, 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
