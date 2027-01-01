import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { redactDeep, redactString, redactWithAuditLedger } from '../src/core/redactor.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

test('redactWithAuditLedger scrubs PII (email, SSN, CN ID, phone, Luhn card) without leaking originals', () => {
  const payload = {
    email: 'alice.smith@company.example',
    ssn: '123-45-6789',
    cnId: '11010119900101123X',
    phone: '+86 13800138000',
    card: '4111-1111-1111-1111',
    safeNumber: '1234567890123456', // fails Luhn -> preserved
    dsn: 'postgres://admin:topSecretDbPass@db.internal:5432/prod',
  };

  const res = redactWithAuditLedger(payload);
  const out = JSON.stringify(res.value);
  assert.ok(!out.includes('alice.smith@company.example'));
  assert.ok(!out.includes('123-45-6789'));
  assert.ok(!out.includes('11010119900101123X'));
  assert.ok(!out.includes('13800138000'));
  assert.ok(!out.includes('4111-1111-1111-1111'));
  assert.ok(!out.includes('topSecretDbPass'));
  assert.equal(res.value.safeNumber, '1234567890123456');

  // Audit ledger tracks rule, category, path, masked preview, and hash prefix with zero raw leaks
  assert.ok(res.ledger.length >= 6);
  assert.ok(res.summary.byCategory.pii >= 5);
  assert.ok(res.summary.byCategory.secret >= 1);
  const ledgerJson = JSON.stringify(res.ledger);
  assert.ok(!ledgerJson.includes('alice.smith@company.example'));
  assert.ok(!ledgerJson.includes('topSecretDbPass'));
  assert.ok(res.ledger.every((entry) => /^[a-f0-9]{8}$/.test(entry.sha256Prefix)));
});

test('redactDeep preserves backward compatibility when includePii/includeLedger are omitted', () => {
  const res = redactDeep({ email: 'dev@example.com', note: 'clean' });
  assert.equal(res.value.email, 'dev@example.com');
  assert.equal(res.ledger, undefined);
  assert.equal(res.count, 0);
});

test('redactString handles URL credentials cleanly', () => {
  const out = redactString('connecting to redis://default:s3cr3tpass@127.0.0.1:6379/0', undefined, { includePii: false });
  assert.ok(!out.includes('s3cr3tpass'));
  assert.ok(out.includes('redis://default:[REDACTED:url-password]@127.0.0.1:6379/0'));
});

test('redactWithAuditLedger tracks nested array and Error paths in audit ledger', () => {
  const err = new Error('Leak Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig123456789');
  const res = redactWithAuditLedger({ items: [{ msg: 'mail bob@example.org' }], err });
  const paths = res.ledger.map((e) => e.path);
  assert.ok(paths.includes('$.items[0].msg'));
  assert.ok(paths.some((p) => p.startsWith('$.err.')));
  assert.ok(res.summary.byCategory.jwt >= 1);
});

test('CLI redact emits clean JSON and optional --ledger audit summary', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-redact-cli-'));
  try {
    const inFile = path.join(tmp, 'raw.json');
    const outFile = path.join(tmp, 'clean.json');
    fs.writeFileSync(inFile, JSON.stringify({ user: 'carol@example.com', api_key: 'sk-live-secret1234567890' }), 'utf8');

    const r = spawnSync(process.execPath, [CLI_PATH, 'redact', inFile, '--out', outFile, '--ledger'], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const parsed = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.ok(parsed.summary.totalRedactions >= 2);
    assert.ok(Array.isArray(parsed.ledger));
    assert.ok(!JSON.stringify(parsed).includes('carol@example.com'));
    assert.ok(!JSON.stringify(parsed).includes('sk-live-secret1234567890'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('redactWithAuditLedger scrubs inline SSN string value and preserves non-PII text', () => {
  const res = redactWithAuditLedger({ note: 'reported ssn 123-45-6789 and order #88210' });
  assert.equal(res.summary.byCategory.pii, 1);
  assert.ok(res.value.note.includes('[REDACTED:ssn]'));
  assert.ok(res.value.note.includes('order #88210'));
});

test('redactWithAuditLedger handles US phone numbers and preserves short IDs', () => {
  const res = redactWithAuditLedger({ contact: 'call (415) 555-0199 ref 12345' });
  assert.ok(res.value.contact.includes('[REDACTED:phone]'));
  assert.ok(res.value.contact.includes('ref 12345'));
});

test('redactWithAuditLedger ledger never mutates input object and handles circular refs', () => {
  const raw = { mail: 'dan@example.net' };
  raw.self = raw;
  const res = redactWithAuditLedger(raw);
  assert.equal(raw.mail, 'dan@example.net');
  assert.equal(res.value.self, '[Circular]');
  assert.ok(res.value.mail.includes('[REDACTED:email]'));
});
