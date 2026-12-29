import test from 'node:test';
import assert from 'node:assert/strict';
import { RingBuffer } from '../src/core/ring_buffer.js';

test('evicts events older than windowMs rolling window', () => {
  let now = 100_000;
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => now });

  rb.log('info', 'old event', {}, 100_000);
  rb.log('info', 'mid event', {}, 130_000);
  now = 165_000;
  rb.log('error', 'new event', {}, 165_000);

  const snap = rb.snapshot();
  assert.equal(snap.length, 2);
  assert.equal(snap[0].summary, 'mid event');
  assert.equal(snap[1].summary, 'new event');

  const stats = rb.stats();
  assert.equal(stats.evictedByAge, 1);
  assert.equal(stats.totalPushed, 3);
});

test('drops late-arriving events older than active cutoff', () => {
  let now = 200_000;
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => now });

  rb.log('info', 'current', {}, 200_000);
  const dropped = rb.log('warn', 'stale arrival', {}, 100_000);
  assert.equal(dropped, null);
  assert.equal(rb.snapshot().length, 1);
  assert.equal(rb.stats().evictedByAge, 1);
});

test('enforces maxEvents cap FIFO', () => {
  const rb = new RingBuffer({ windowMs: 60_000, maxEvents: 3, clock: () => 1_000 });
  for (let i = 1; i <= 5; i += 1) {
    rb.log('info', `msg-${i}`, {}, 1_000 + i);
  }
  const snap = rb.snapshot();
  assert.deepEqual(snap.map((e) => e.summary), ['msg-3', 'msg-4', 'msg-5']);
  assert.equal(rb.stats().evictedByCount, 2);
});

test('enforces maxFrames cap without discarding console logs', () => {
  const rb = new RingBuffer({ windowMs: 60_000, maxEvents: 20, maxFrames: 2, clock: () => 5_000 });
  rb.log('error', 'keep me', {}, 5_010);
  rb.frame({ label: 'f1', dataUrl: 'data:image/svg+xml,<svg/>' }, 5_020);
  rb.frame({ label: 'f2', dataUrl: 'data:image/svg+xml,<svg/>' }, 5_030);
  rb.log('info', 'keep me too', {}, 5_040);
  rb.frame({ label: 'f3', dataUrl: 'data:image/svg+xml,<svg/>' }, 5_050);

  const snap = rb.snapshot();
  const frames = snap.filter((e) => e.type === 'frame');
  const logs = snap.filter((e) => e.type === 'console');
  assert.deepEqual(frames.map((f) => f.summary), ['f2', 'f3']);
  assert.equal(logs.length, 2);
  assert.equal(rb.stats().evictedByFrames, 1);
});

test('enforces maxBytes budget and drops single oversized event', () => {
  const rb = new RingBuffer({ windowMs: 60_000, maxBytes: 700, clock: () => 1_000 });
  rb.log('info', 'first small', { pad: 'a'.repeat(180) }, 1_000);
  rb.log('info', 'second small', { pad: 'b'.repeat(180) }, 1_010);
  rb.log('info', 'third small', { pad: 'c'.repeat(180) }, 1_020);

  const stats = rb.stats();
  assert.ok(stats.bytes <= 700, `Expected bytes <= 700, got ${stats.bytes}`);
  assert.ok(stats.evictedByBytes >= 1);

  const countBefore = rb.snapshot().length;
  const dropped = rb.log('error', 'huge', { pad: 'x'.repeat(2_000) }, 1_030);
  assert.equal(dropped, null);
  assert.equal(rb.snapshot().length, countBefore);
});

test('maintains chronological ordering and multimodal helpers', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 10_000 });
  rb.network({ method: 'POST', url: '/api/pay', status: 500, durationMs: 210 }, 9_500);
  rb.dom('click', 'button#pay', {}, 9_100);
  rb.error(new TypeError('Cannot read id'), {}, 9_600);
  rb.git({ branch: 'main', commit: 'abcdef1234', modifiedFiles: ['a.js'] }, 9_000);

  const snap = rb.snapshot();
  assert.deepEqual(snap.map((e) => e.type), ['git', 'dom', 'network', 'error']);
  assert.equal(rb.snapshot({ types: ['network'] })[0].severity, 'error');
  assert.equal(rb.stats().countsByType.error, 1);

  rb.clear();
  assert.equal(rb.snapshot().length, 0);
});
