import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RingBuffer } from '../src/core/ring_buffer.js';
import { redactDeep } from '../src/core/redactor.js';
import {
  canonicalStringify,
  createAuthLoopDemo,
  createCheckoutRaceDemo,
  freezeCapsule,
  loadCapsule,
  loadCapsulesFromDir,
  saveCapsule,
  verifyCapsule,
} from '../src/core/capsule.js';

test('redactDeep scrubs Bearer tokens, API keys, cookies, Authorization headers, and passwords without mutating input', () => {
  const raw = {
    url: 'https://api.example.com/v1/charge?api_key=super_secret_query_val&ok=1',
    headers: {
      Authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234567890',
      Cookie: 'session=abc123secret; csrftoken=csrf987654',
      'x-api-key': 'sk-live-secret9876543210abcd',
      accept: 'application/json',
    },
    body: {
      username: 'alice',
      password: 'MySuperSecretPassword!',
      notes: 'leaked aws AKIAIOSFODNN7EXAMPLE and gh ghp_0123456789abcdefghijklmnop',
    },
    pem: '-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqh\n-----END PRIVATE KEY-----',
  };

  const originalJson = JSON.stringify(raw);
  const { value, count, rules } = redactDeep(raw);

  // Input untouched
  assert.equal(JSON.stringify(raw), originalJson);
  assert.ok(count >= 6);
  assert.ok(Object.keys(rules).length >= 4);

  const out = JSON.stringify(value);
  assert.ok(!out.includes('super_secret_query_val'));
  assert.ok(!out.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
  assert.ok(!out.includes('abc123secret'));
  assert.ok(!out.includes('sk-live-secret9876543210abcd'));
  assert.ok(!out.includes('MySuperSecretPassword!'));
  assert.ok(!out.includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(!out.includes('ghp_0123456789abcdefghijklmnop'));
  assert.ok(!out.includes('MIIEvgIBADANBgkqh'));
  assert.equal(value.body.username, 'alice');
  assert.equal(value.headers.accept, 'application/json');
  assert.ok(value.headers.Authorization.startsWith('Bearer [REDACTED:'));
});

test('redactDeep handles circular references safely', () => {
  const node = { name: 'root', token: 'top-secret' };
  node.self = node;
  const { value, count } = redactDeep(node);
  assert.equal(value.self, '[Circular]');
  assert.ok(value.token.includes('[REDACTED:'));
  assert.ok(count >= 1);
});

test('canonicalStringify produces identical output regardless of key order', () => {
  const a = canonicalStringify({ z: 1, a: { d: 4, c: [3, { b: 2, a: 1 }] } });
  const b = canonicalStringify({ a: { c: [3, { a: 1, b: 2 }], d: 4 }, z: 1 });
  assert.equal(a, b);
});

test('freezeCapsule creates immutable, redacted, SHA-256 verified bundle and detects tampering', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 1_700_000_010_000 });
  rb.log('info', 'Sending token Bearer secretTokenValue123456', {}, 1_700_000_001_000);
  rb.network({
    method: 'POST',
    url: '/api/login',
    status: 500,
    durationMs: 145,
    requestHeaders: { authorization: 'Bearer anotherSecret987654' },
    requestBody: { email: 'dev@example.com', password: 'pw-should-be-scrubbed' },
  }, 1_700_000_005_000);

  const cap = freezeCapsule(rb, { id: 'unit-test-cap', title: 'Login 500' });
  assert.ok(Object.isFrozen(cap));
  assert.ok(Object.isFrozen(cap.events));
  assert.ok(cap.redaction.count >= 3);
  assert.ok(!JSON.stringify(cap).includes('secretTokenValue123456'));
  assert.ok(!JSON.stringify(cap).includes('pw-should-be-scrubbed'));

  const okCheck = verifyCapsule(cap);
  assert.equal(okCheck.valid, true);
  assert.equal(okCheck.shaMatch, true);

  // Tamper with a copy
  const tampered = structuredClone(cap);
  tampered.events[0].summary = 'forged message';
  const badCheck = verifyCapsule(tampered);
  assert.equal(badCheck.valid, false);
  assert.equal(badCheck.shaMatch, false);
});

test('saveCapsule, loadCapsule, and loadCapsulesFromDir round-trip cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-capsule-test-'));
  try {
    const demo = createCheckoutRaceDemo();
    const outPath = path.join(tmpDir, 'demo.capsule.json');
    saveCapsule(demo, outPath);
    const loaded = loadCapsule(outPath);
    assert.equal(loaded.id, 'checkout-500-race');
    assert.equal(verifyCapsule(loaded).valid, true);

    const discovered = loadCapsulesFromDir(tmpDir);
    assert.equal(discovered.length, 1);
    assert.equal(discovered[0].verification.valid, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('built-in demos are deterministic, SHA-256 verified, and scrubbed of raw secrets', () => {
  const demo1a = createCheckoutRaceDemo();
  const demo1b = createCheckoutRaceDemo();
  assert.equal(demo1a.integrity.sha256, demo1b.integrity.sha256);
  assert.equal(verifyCapsule(demo1a).valid, true);
  assert.ok(demo1a.summary.frameCount >= 5);
  assert.ok(demo1a.summary.failedRequests >= 2);
  assert.ok(demo1a.redaction.count >= 5);

  const rawJson1 = JSON.stringify(demo1a);
  assert.ok(!rawJson1.includes('demoSignatureValue99'));
  assert.ok(!rawJson1.includes('sk-live-demo9876543210abcdef'));
  assert.ok(!rawJson1.includes('hunter2-demo-password'));
  assert.ok(!rawJson1.includes('sess_99a8b7c6d5e4f3'));

  const demo2 = createAuthLoopDemo();
  assert.equal(verifyCapsule(demo2).valid, true);
  assert.ok(!JSON.stringify(demo2).includes('rt_demo_secret_987654321'));
});
