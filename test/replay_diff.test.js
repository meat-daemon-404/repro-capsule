import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { RingBuffer } from '../src/core/ring_buffer.js';
import { freezeCapsule, saveCapsule } from '../src/core/capsule.js';
import { diffCapsulesHttp, renderReplayDiffHtml } from '../src/core/replay_diff.js';
import { createServer } from '../src/server.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

function buildPairCapsules() {
  const rbA = new RingBuffer({ windowMs: 60_000, clock: () => 10_000 });
  rbA.network({ method: 'GET', url: '/api/health', status: 200, durationMs: 40, responseBody: { ok: true, ver: '1' } }, 1_000);
  rbA.network({ method: 'POST', url: '/api/checkout', status: 200, durationMs: 120, responseBody: { ok: true } }, 2_000);
  rbA.network({ method: 'GET', url: '/api/legacy', status: 500, durationMs: 300, responseBody: { error: 'boom' } }, 3_000);
  rbA.network({ method: 'GET', url: '/api/slow', status: 200, durationMs: 100, responseBody: { rows: 5 } }, 4_000);
  rbA.network({ method: 'DELETE', url: '/api/old', status: 204, durationMs: 25 }, 5_000);

  const rbB = new RingBuffer({ windowMs: 60_000, clock: () => 10_000 });
  rbB.network({ method: 'GET', url: '/api/health', status: 200, durationMs: 42, responseBody: { ok: true, ver: '2' } }, 1_000);
  rbB.network({ method: 'POST', url: '/api/checkout', status: 500, durationMs: 180, responseBody: { error: 'constraint' } }, 2_000);
  rbB.network({ method: 'GET', url: '/api/legacy', status: 200, durationMs: 90, responseBody: { fixed: true } }, 3_000);
  rbB.network({ method: 'GET', url: '/api/slow', status: 200, durationMs: 250, responseBody: { rows: 5 } }, 4_000);
  rbB.network({ method: 'POST', url: '/api/new-hook', status: 201, durationMs: 60, responseBody: { id: '<script>x</script>' } }, 5_000);

  return [
    freezeCapsule(rbA, { id: 'cap-base', title: 'Baseline' }),
    freezeCapsule(rbB, { id: 'cap-cand', title: 'Candidate' }),
  ];
}

test('diffCapsulesHttp detects status regressions, fixes, latency regressions, payload diffs, added and removed endpoints', () => {
  const [base, cand] = buildPairCapsules();
  const diff = diffCapsulesHttp(base, cand);
  assert.equal(diff.summary.totalPairs, 6);
  assert.equal(diff.summary.matched, 4);
  assert.equal(diff.summary.statusRegressions, 1);
  assert.equal(diff.summary.statusFixes, 1);
  assert.equal(diff.summary.latencyRegressions, 1);
  assert.equal(diff.summary.payloadChanged, 1);
  assert.equal(diff.summary.added, 1);
  assert.equal(diff.summary.removed, 1);
});

test('diffCapsulesHttp handles empty capsules cleanly', () => {
  const emptyA = freezeCapsule([], { id: 'e1' });
  const emptyB = freezeCapsule([], { id: 'e2' });
  const diff = diffCapsulesHttp(emptyA, emptyB);
  assert.equal(diff.summary.totalPairs, 0);
  const html = renderReplayDiffHtml(diff);
  assert.ok(html.includes('<!doctype html>'));
});

test('renderReplayDiffHtml outputs zero-CDN Warp HTML with strict CSP and XSS escaping', () => {
  const [base, cand] = buildPairCapsules();
  const html = renderReplayDiffHtml(diffCapsulesHttp(base, cand));
  assert.ok(html.includes('#2b2622')); // Warp warm canvas
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(!/https?:\/\//i.test(html));
  assert.ok(!html.includes('<script>x</script>'));
  assert.ok(html.includes('&lt;script&gt;x&lt;/script&gt;'));
  assert.ok(html.includes('status-regression'));
  assert.ok(html.includes('status-fixed'));
});

test('CLI replay-diff exports both HTML and JSON diff reports', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-diff-cli-'));
  try {
    const [base, cand] = buildPairCapsules();
    const fA = path.join(tmp, 'a.capsule.json');
    const fB = path.join(tmp, 'b.capsule.json');
    const outHtml = path.join(tmp, 'diff.html');
    saveCapsule(base, fA);
    saveCapsule(cand, fB);

    const r1 = spawnSync(process.execPath, [CLI_PATH, 'replay-diff', fA, fB, '--out', outHtml], { encoding: 'utf8' });
    assert.equal(r1.status, 0, r1.stderr);
    assert.ok(fs.readFileSync(outHtml, 'utf8').includes('HTTP Replay Diff'));

    const r2 = spawnSync(process.execPath, [CLI_PATH, 'replay-diff', fA, fB, '--format', 'json'], { encoding: 'utf8' });
    assert.equal(r2.status, 0, r2.stderr);
    const json = JSON.parse(r2.stdout);
    assert.equal(json.summary.statusRegressions, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('HTTP server exposes /api/capsules/:base/diff/:cand (JSON & HTML) and format=fetch ticket', async () => {
  const { server } = createServer({ includeDemos: true });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const diffJson = await fetch(`${baseUrl}/api/capsules/checkout-500-race/diff/auth-token-expiry-loop`).then((r) => r.json());
    assert.ok(diffJson.summary.totalPairs > 0);

    const diffHtmlRes = await fetch(`${baseUrl}/api/capsules/checkout-500-race/diff/auth-token-expiry-loop?format=html`);
    assert.equal(diffHtmlRes.status, 200);
    assert.ok((diffHtmlRes.headers.get('content-security-policy') || '').includes("default-src 'none'"));

    const missing = await fetch(`${baseUrl}/api/capsules/checkout-500-race/diff/nope`);
    assert.equal(missing.status, 404);

    const fetchScript = await fetch(`${baseUrl}/api/capsules/checkout-500-race/ticket?format=fetch`).then((r) => r.text());
    assert.ok(fetchScript.includes('await fetch('));
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('diffCapsulesHttp detects latency improvement and aligns duplicate endpoint calls in order', () => {
  const rbA = new RingBuffer({ windowMs: 60_000, clock: () => 5_000 });
  rbA.network({ method: 'POST', url: '/api/charge', status: 200, durationMs: 400 }, 1_000);
  rbA.network({ method: 'POST', url: '/api/charge', status: 500, durationMs: 200 }, 1_200);

  const rbB = new RingBuffer({ windowMs: 60_000, clock: () => 5_000 });
  rbB.network({ method: 'POST', url: '/api/charge', status: 200, durationMs: 120 }, 1_000);
  rbB.network({ method: 'POST', url: '/api/charge', status: 200, durationMs: 110 }, 1_200);

  const diff = diffCapsulesHttp(freezeCapsule(rbA, { id: 'a' }), freezeCapsule(rbB, { id: 'b' }));
  assert.equal(diff.summary.matched, 2);
  assert.equal(diff.pairs[0].outcome, 'latency-improved');
  assert.equal(diff.pairs[1].outcome, 'status-fixed');
});
