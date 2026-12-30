/**
 * Immutable forensic capsule freezer, SHA-256 integrity verifier,
 * persistence helpers, and built-in deterministic demo capsules.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { RingBuffer } from './ring_buffer.js';
import { redactDeep } from './redactor.js';

export const CAPSULE_FORMAT = 'repro-capsule/v1';

/**
 * Deterministic JSON serializer with recursively sorted object keys.
 * Guarantees identical SHA-256 digests across runtimes and key orders.
 */
export function canonicalStringify(value) {
  if (value === null || value === undefined) return 'null';
  const t = typeof value;
  if (t === 'number') return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'bigint') return JSON.stringify(value.toString());
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? 'null' : JSON.stringify(value.toISOString());
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  if (t === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
  }
  return 'null';
}

export function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function deepFreeze(obj) {
  if (obj === null || typeof obj !== 'object' || Object.isFrozen(obj)) {
    return obj;
  }
  Object.freeze(obj);
  for (const key of Object.keys(obj)) {
    deepFreeze(obj[key]);
  }
  return obj;
}

function computeSummary(events, gitMeta) {
  const countsByType = {};
  const countsBySeverity = {};
  let failedRequests = 0;
  let slowRequests = 0;
  let networkCount = 0;
  let errorCount = 0;
  let primaryError = null;
  let slowestRequest = null;

  for (const ev of events) {
    countsByType[ev.type] = (countsByType[ev.type] || 0) + 1;
    countsBySeverity[ev.severity] = (countsBySeverity[ev.severity] || 0) + 1;

    if (ev.type === 'error' || ev.severity === 'error' || ev.severity === 'fatal') {
      errorCount += 1;
      if (!primaryError && (ev.type === 'error' || ev.severity === 'fatal')) {
        primaryError = {
          seq: ev.seq,
          ts: ev.ts,
          summary: ev.summary,
          name: ev.data?.name || 'Error',
          message: ev.data?.message || ev.summary,
        };
      }
    }

    if (ev.type === 'network') {
      networkCount += 1;
      const status = Number(ev.data?.status || 0);
      const durationMs = Number(ev.data?.durationMs || 0);
      if (status >= 400 || ev.data?.failed) failedRequests += 1;
      if (durationMs >= 300) slowRequests += 1;
      if (!slowestRequest || durationMs > slowestRequest.durationMs) {
        slowestRequest = {
          seq: ev.seq,
          method: ev.data?.method || 'GET',
          url: ev.data?.url || '/',
          status,
          durationMs,
        };
      }
    }
  }

  if (!primaryError) {
    const firstErr = events.find((e) => e.severity === 'error' || e.severity === 'fatal');
    if (firstErr) {
      primaryError = {
        seq: firstErr.seq,
        ts: firstErr.ts,
        summary: firstErr.summary,
        name: firstErr.data?.name || firstErr.type,
        message: firstErr.summary,
      };
    }
  }

  const startTs = events.length > 0 ? events[0].ts : null;
  const endTs = events.length > 0 ? events[events.length - 1].ts : null;

  return {
    eventCount: events.length,
    frameCount: countsByType.frame || 0,
    networkCount,
    failedRequests,
    slowRequests,
    errorCount,
    startTs,
    endTs,
    durationMs: startTs !== null && endTs !== null ? endTs - startTs : 0,
    countsByType,
    countsBySeverity,
    primaryError,
    slowestRequest,
    dirtyFileCount: Array.isArray(gitMeta?.modifiedFiles) ? gitMeta.modifiedFiles.length : 0,
  };
}

/**
 * Compute integrity block for a capsule object (excluding its `integrity` key).
 */
export function computeIntegrity(capsuleWithoutIntegrity) {
  const canonical = canonicalStringify(capsuleWithoutIntegrity);
  return {
    algorithm: 'sha256',
    sha256: sha256Hex(canonical),
    eventCount: Array.isArray(capsuleWithoutIntegrity.events)
      ? capsuleWithoutIntegrity.events.length
      : 0,
    canonicalBytes: Buffer.byteLength(canonical, 'utf8'),
  };
}

/**
 * Freeze a RingBuffer (or array of events) into an immutable, redacted,
 * SHA-256 checksummed `.capsule.json` object.
 * @param {RingBuffer|object[]} source
 * @param {object} [meta]
 * @returns {Readonly<object>}
 */
export function freezeCapsule(source, meta = {}) {
  const rawEvents = source instanceof RingBuffer
    ? source.snapshot()
    : Array.isArray(source)
      ? source
      : [];

  const sortedEvents = [...rawEvents].sort((a, b) => (a.ts || 0) - (b.ts || 0) || (a.seq || 0) - (b.seq || 0));

  const windowMs = source instanceof RingBuffer
    ? source.windowMs
    : Number(meta.windowMs || 60_000);

  // Pull latest git event if caller didn't pass explicit git metadata.
  const latestGitEvent = [...sortedEvents].reverse().find((e) => e.type === 'git');
  const rawGit = meta.git || latestGitEvent?.data || {
    branch: 'unknown',
    commit: '',
    dirty: false,
    modifiedFiles: [],
    diff: '',
  };

  const rawEnv = {
    app: meta.environment?.app || 'local-app',
    route: meta.environment?.route || '/',
    viewport: meta.environment?.viewport || '1440x900',
    browser: meta.environment?.browser || 'Chromium',
    os: meta.environment?.os || process.platform,
    node: meta.environment?.node || process.version,
  };

  const redactedEventsRes = redactDeep(sortedEvents);
  const redactedMetaRes = redactDeep({
    title: meta.title || 'Frozen Bug Capsule',
    description: meta.description || '',
    environment: rawEnv,
    git: rawGit,
  });

  const mergedRules = { ...redactedMetaRes.rules };
  for (const [rule, cnt] of Object.entries(redactedEventsRes.rules)) {
    mergedRules[rule] = (mergedRules[rule] || 0) + cnt;
  }

  const redactionCount = redactedMetaRes.count + redactedEventsRes.count;
  const events = redactedEventsRes.value;
  const git = redactedMetaRes.value.git;
  const environment = redactedMetaRes.value.environment;
  const summary = computeSummary(events, git);

  const createdAt = meta.createdAt
    || (summary.endTs !== null ? new Date(summary.endTs).toISOString() : new Date().toISOString());

  const id = meta.id || `capsule-${sha256Hex(`${createdAt}:${redactedMetaRes.value.title}:${events.length}`).slice(0, 12)}`;

  const body = {
    format: CAPSULE_FORMAT,
    id,
    title: redactedMetaRes.value.title,
    description: redactedMetaRes.value.description,
    createdAt,
    windowMs,
    environment,
    git,
    summary,
    redaction: {
      count: redactionCount,
      rules: mergedRules,
    },
    events,
  };

  const integrity = computeIntegrity(body);
  return deepFreeze({ ...body, integrity });
}

/**
 * Verify a capsule's format, event count, and SHA-256 canonical digest.
 * @param {object} capsule
 */
export function verifyCapsule(capsule) {
  if (!capsule || typeof capsule !== 'object' || Array.isArray(capsule)) {
    return { valid: false, formatValid: false, shaMatch: false, eventCountMatch: false, reason: 'Capsule must be a non-null object' };
  }
  const formatValid = capsule.format === CAPSULE_FORMAT;
  if (!Array.isArray(capsule.events)) {
    return { valid: false, formatValid, shaMatch: false, eventCountMatch: false, reason: 'Capsule events must be an array' };
  }
  if (!capsule.integrity || typeof capsule.integrity !== 'object') {
    return { valid: false, formatValid, shaMatch: false, eventCountMatch: false, reason: 'Missing integrity header' };
  }
  if (capsule.integrity.algorithm !== 'sha256') {
    return { valid: false, formatValid, shaMatch: false, eventCountMatch: false, reason: `Unsupported algorithm: ${capsule.integrity.algorithm}` };
  }
  if (typeof capsule.integrity.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(capsule.integrity.sha256)) {
    return { valid: false, formatValid, shaMatch: false, eventCountMatch: false, reason: 'Malformed SHA-256 digest in integrity header' };
  }
  const { integrity, ...body } = capsule;
  const computed = computeIntegrity(body);
  const shaMatch = computed.sha256 === integrity.sha256.toLowerCase();
  const eventCountMatch = computed.eventCount === integrity.eventCount;
  const valid = formatValid && shaMatch && eventCountMatch;

  let reason = 'ok';
  if (!formatValid) reason = `Unexpected format: ${capsule.format}`;
  else if (!shaMatch) reason = 'SHA-256 mismatch: capsule payload was modified after freezing';
  else if (!eventCountMatch) reason = 'Event count mismatch';

  return {
    valid,
    formatValid,
    shaMatch,
    eventCountMatch,
    expected: integrity.sha256,
    actual: computed.sha256,
    canonicalBytes: computed.canonicalBytes,
    eventCount: computed.eventCount,
    reason,
  };
}

/**
 * Save a capsule JSON file atomically with unique temp filename and cleanup.
 */
export function saveCapsule(capsule, filePath) {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  const nonce = crypto.randomBytes(4).toString('hex');
  const tmp = `${abs}.${process.pid}.${nonce}.tmp`;
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(capsule, null, 2)}\n`, 'utf8');
    fs.renameSync(tmp, abs);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // Best-effort temp file cleanup.
    }
    throw err;
  }
  return abs;
}

/**
 * Load a capsule JSON file from disk.
 */
export function loadCapsule(filePath) {
  const abs = path.resolve(filePath);
  const raw = fs.readFileSync(abs, 'utf8');
  return JSON.parse(raw);
}

/**
 * Load all `*.capsule.json` files from a directory and attach verification state.
 */
export function loadCapsulesFromDir(dirPath) {
  if (!dirPath || !fs.existsSync(dirPath)) return [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  const loaded = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith('.capsule.json')) continue;
    const fullPath = path.join(dirPath, entry.name);
    try {
      const capsule = loadCapsule(fullPath);
      if (capsule && capsule.id && Array.isArray(capsule.events)) {
        loaded.push({
          capsule,
          filePath: fullPath,
          verification: verifyCapsule(capsule),
        });
      }
    } catch {
      // Skip malformed files instead of crashing discovery.
    }
  }
  return loaded;
}

// ── Built-in SVG frame thumbnail builder (zero external assets) ──────────────

function escapeXml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function makeFrameSvgDataUrl({ route, title, badge, badgeColor = '#c9c0ad', lines = [], statusBar = '', modal = null }) {
  const rowsXml = lines
    .map((line, i) => {
      const y = 68 + i * 20;
      const color = line.color || '#c9c0ad';
      const right = line.right
        ? `<text x="292" y="${y}" text-anchor="end" fill="${line.rightColor || '#dad2c1'}" font-family="monospace" font-size="9">${escapeXml(line.right)}</text>`
        : '';
      return `
        <rect x="18" y="${y - 10}" width="284" height="15" rx="2" fill="${line.bg || '#332e2a'}" />
        <text x="24" y="${y}" fill="${color}" font-family="monospace" font-size="9">${escapeXml(line.text)}</text>
        ${right}
      `;
    })
    .join('');

  const modalXml = modal
    ? `
      <rect x="34" y="64" width="252" height="74" rx="4" fill="#2b2622" stroke="${modal.border || '#d97a6c'}" stroke-width="1.2" />
      <text x="46" y="82" fill="${modal.titleColor || '#d97a6c'}" font-family="sans-serif" font-size="10" font-weight="600">${escapeXml(modal.title)}</text>
      <text x="46" y="99" fill="#c9c0ad" font-family="monospace" font-size="8.5">${escapeXml(modal.body1 || '')}</text>
      <text x="46" y="114" fill="#aea69c" font-family="monospace" font-size="8.5">${escapeXml(modal.body2 || '')}</text>
      <rect x="46" y="121" width="76" height="11" rx="2" fill="${modal.ctaBg || '#f7f5f0'}" />
      <text x="84" y="129" text-anchor="middle" fill="#2b2622" font-family="sans-serif" font-size="7.5" font-weight="600">${escapeXml(modal.cta || 'Inspect')}</text>
    `
    : '';

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 180" width="320" height="180">
  <rect width="320" height="180" fill="#26211d" />
  <rect x="0.5" y="0.5" width="319" height="179" rx="4" fill="#2b2622" stroke="#3f3a36" />
  <rect x="1" y="1" width="318" height="24" fill="#322d29" />
  <circle cx="14" cy="13" r="3" fill="#59524c" />
  <circle cx="24" cy="13" r="3" fill="#59524c" />
  <circle cx="34" cy="13" r="3" fill="#59524c" />
  <rect x="52" y="6" width="186" height="14" rx="2" fill="#26211d" stroke="#3f3a36" stroke-width="0.6" />
  <text x="60" y="16" fill="#aea69c" font-family="monospace" font-size="8">${escapeXml(route)}</text>
  <rect x="248" y="6" width="60" height="14" rx="7" fill="#383330" stroke="${badgeColor}" stroke-width="0.8" />
  <text x="278" y="16" text-anchor="middle" fill="${badgeColor}" font-family="monospace" font-size="7.5">${escapeXml(badge)}</text>
  <text x="18" y="45" fill="#f7f5f0" font-family="sans-serif" font-size="11.5" font-weight="600">${escapeXml(title)}</text>
  <line x1="18" y1="52" x2="302" y2="52" stroke="#3f3a36" stroke-width="1" />
  ${rowsXml}
  ${modalXml}
  <rect x="1" y="156" width="318" height="23" fill="#322d29" />
  <text x="18" y="170" fill="#aea69c" font-family="monospace" font-size="8">${escapeXml(statusBar)}</text>
</svg>`;

  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

// ── Built-in demo capsule 1: checkout-500-race ───────────────────────────────

export function createCheckoutRaceDemo() {
  const baseTs = Date.parse('2026-12-29T11:59:00.000Z');
  const ring = new RingBuffer({
    windowMs: 60_000,
    maxEvents: 500,
    clock: () => baseTs + 58_420,
  });

  const gitSnapshot = {
    branch: 'feat/promo-stacking',
    commit: '9c4e2b1d7f0a3c8824e7b51c60a21e8df4b2a910',
    dirty: true,
    modifiedFiles: [
      'src/hooks/useCheckout.ts',
      'src/components/PlaceOrderButton.tsx',
    ],
    diffSummary: '+14 -5 across 2 files (missing isSubmitting lock before await)',
    diff: [
      'diff --git a/src/hooks/useCheckout.ts b/src/hooks/useCheckout.ts',
      'index 4ab2c91..88de102 100644',
      '--- a/src/hooks/useCheckout.ts',
      '+++ b/src/hooks/useCheckout.ts',
      '@@ -42,11 +42,20 @@ export function useCheckout(cartId: string) {',
      '   const [promoCode, setPromoCode] = useState<string>("");',
      '   const [isSubmitting, setIsSubmitting] = useState(false);',
      ' ',
      '   async function placeOrder(idempotencyKey: string) {',
      '-    if (isSubmitting) return;',
      '-    setIsSubmitting(true);',
      '+    // BUG: lock moved below async promo revalidation allows double-submit race',
      '+    const quote = await revalidateCartWithPromo(cartId, promoCode);',
      '+    if (quote.expired) {',
      '+      setPromoCode("");',
      '+      return;',
      '+    }',
      '+    setIsSubmitting(true);',
      '     try {',
      '       return await api.post("/api/v2/checkout/charge", {',
      '         cartId,',
      '         promoCode,',
      '         idempotencyKey,',
      '       });',
      '     } finally {',
      '       setIsSubmitting(false);',
      '     }',
      '   }',
      'diff --git a/src/components/PlaceOrderButton.tsx b/src/components/PlaceOrderButton.tsx',
      'index 1f08b43..7c19e10 100644',
      '--- a/src/components/PlaceOrderButton.tsx',
      '+++ b/src/components/PlaceOrderButton.tsx',
      '@@ -14,7 +14,7 @@ export function PlaceOrderButton({ onSubmit, busy }: Props) {',
      '   return (',
      '     <button',
      '       data-testid="place-order-btn"',
      '-      disabled={busy}',
      '+      aria-busy={busy}',
      '       onClick={onSubmit}',
      '     >',
      '       Place Order',
    ].join('\n'),
  };

  // Initial git dirty snapshot inside window
  ring.git(gitSnapshot, baseTs + 1_200);

  // Frame 1: Cart loaded
  ring.frame({
    label: 'Cart loaded',
    route: 'shop.local/checkout',
    badge: '200 OK',
    badgeColor: '#8fb38f',
    caption: 'Cart loaded with 2 items, subtotal $184.00',
    dataUrl: makeFrameSvgDataUrl({
      route: 'shop.local/checkout',
      title: 'Checkout · Cart #4821',
      badge: '200 OK',
      badgeColor: '#8fb38f',
      lines: [
        { text: '1x Mechanical Keycap Set', right: '$96.00' },
        { text: '1x Coiled USB-C Cable', right: '$88.00' },
        { text: 'Promo code: [ enter code ]', color: '#aea69c' },
        { text: 'Total due', right: '$184.00', rightColor: '#f7f5f0', bg: '#383330' },
      ],
      statusBar: 'T-55.0s · idle · place-order-btn enabled',
    }),
  }, baseTs + 3_420);

  ring.network({
    method: 'GET',
    url: '/api/v2/cart?include=items,inventory',
    status: 200,
    statusText: 'OK',
    durationMs: 118,
    timings: { dns: 8, connect: 16, wait: 74, receive: 20 },
    requestHeaders: {
      accept: 'application/json',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDgyMSIsInJvbGUiOiJjdXN0b21lciJ9.demoSignatureValue99',
      cookie: 'session=sess_99a8b7c6d5e4f3; csrftoken=csrf_11223344',
    },
    responseHeaders: { 'content-type': 'application/json', 'x-request-id': 'req_cart_01' },
    responseBody: { cartId: 'cart_4821', items: 2, subtotalCents: 18400, currency: 'USD' },
    initiator: 'src/pages/Checkout.tsx:28',
  }, baseTs + 3_550);

  ring.log('info', 'Hydrated checkout state for cart_4821 (2 items, $184.00)', {
    source: 'checkout.store',
    apiKey: 'sk-live-demo9876543210abcdef',
  }, baseTs + 3_720);

  ring.network({
    method: 'GET',
    url: '/api/v2/inventory/sku-4821',
    status: 200,
    statusText: 'OK',
    durationMs: 84,
    timings: { dns: 0, connect: 0, wait: 66, receive: 18 },
    requestHeaders: { accept: 'application/json' },
    responseBody: { sku: 'sku-4821', inStock: true, reserved: 2, available: 7 },
    initiator: 'src/hooks/useInventory.ts:19',
  }, baseTs + 6_100);

  // User types promo code
  ring.dom('input', 'input[data-testid="promo-input"]', { value: 'SPRING25', trusted: true }, baseTs + 19_200);
  ring.dom('click', 'button[data-testid="apply-promo-btn"]', { text: 'Apply', trusted: true }, baseTs + 20_140);

  ring.network({
    method: 'POST',
    url: '/api/v2/promo/validate?api_key=pk_live_0123456789ABCDEF',
    status: 200,
    statusText: 'OK',
    durationMs: 162,
    timings: { dns: 0, connect: 0, wait: 138, receive: 24 },
    requestHeaders: {
      'content-type': 'application/json',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDgyMSIsInJvbGUiOiJjdXN0b21lciJ9.demoSignatureValue99',
    },
    requestBody: { cartId: 'cart_4821', code: 'SPRING25' },
    responseBody: { valid: true, discountCents: 4600, totalCents: 13800, lockExpiresInMs: 30000 },
    initiator: 'src/hooks/useCheckout.ts:48',
  }, baseTs + 20_180);

  // Frame 2: Promo applied
  ring.frame({
    label: 'Promo SPRING25 applied',
    route: 'shop.local/checkout',
    badge: '-$46.00',
    badgeColor: '#d4a96a',
    caption: 'Promo validated, total recalculated to $138.00',
    dataUrl: makeFrameSvgDataUrl({
      route: 'shop.local/checkout',
      title: 'Checkout · Promo Applied',
      badge: 'SPRING25',
      badgeColor: '#d4a96a',
      lines: [
        { text: 'Subtotal (2 items)', right: '$184.00' },
        { text: 'Promo SPRING25 (25% off)', color: '#8fb38f', right: '-$46.00', rightColor: '#8fb38f' },
        { text: 'Total due', right: '$138.00', rightColor: '#f7f5f0', bg: '#383330' },
        { text: 'Card ending ··4242 · Ready', color: '#aea69c' },
      ],
      statusBar: 'T-37.9s · promo lock active · 30s TTL',
    }),
  }, baseTs + 20_480);

  ring.log('info', 'Applied promo SPRING25; discounted total $138.00', {
    source: 'promo.validator',
    discountCents: 4600,
  }, baseTs + 20_520);

  // Re-auth form check injecting password field so redactor shows scrubbing
  ring.dom('input', 'input[name="confirm-cvv-pin"]', {
    password: 'hunter2-demo-password',
    masked: true,
  }, baseTs + 41_900);

  // User double-clicks Place Order within 180ms!
  ring.dom('click', 'button[data-testid="place-order-btn"]', {
    text: 'Place Order',
    clickIndex: 1,
    idempotencyKey: 'idem_8f3a19c0',
  }, baseTs + 48_120);

  ring.log('warn', 'PlaceOrderButton still clickable (aria-busy only, disabled removed)', {
    source: 'ui.a11y',
    isSubmitting: false,
  }, baseTs + 48_190);

  ring.dom('click', 'button[data-testid="place-order-btn"]', {
    text: 'Place Order',
    clickIndex: 2,
    deltaMs: 180,
    idempotencyKey: 'idem_8f3a19c0',
  }, baseTs + 48_300);

  // Frame 3: Double-click spinner
  ring.frame({
    label: 'Double submit in flight',
    route: 'shop.local/checkout',
    badge: '2x POST',
    badgeColor: '#d4a96a',
    caption: 'Two concurrent checkout/charge calls share idem_8f3a19c0',
    dataUrl: makeFrameSvgDataUrl({
      route: 'shop.local/checkout',
      title: 'Submitting Order...',
      badge: '2x POST',
      badgeColor: '#d4a96a',
      lines: [
        { text: 'POST /checkout/charge #1', color: '#dad2c1', right: 'pending', rightColor: '#d4a96a' },
        { text: 'POST /checkout/charge #2', color: '#dad2c1', right: 'pending', rightColor: '#d4a96a' },
        { text: 'idempotencyKey: idem_8f3a19c0', color: '#aea69c' },
        { text: 'Button disabled: false (BUG)', color: '#d97a6c', bg: '#382a27' },
      ],
      statusBar: 'T-10.0s · race detected · 2 requests in flight',
    }),
  }, baseTs + 48_410);

  // Revalidation calls
  ring.network({
    method: 'POST',
    url: '/api/v2/promo/revalidate',
    status: 200,
    statusText: 'OK',
    durationMs: 245,
    timings: { dns: 0, connect: 0, wait: 221, receive: 24 },
    requestBody: { cartId: 'cart_4821', code: 'SPRING25' },
    responseBody: { valid: true, locked: true },
    initiator: 'src/hooks/useCheckout.ts:46',
  }, baseTs + 48_135);

  ring.network({
    method: 'POST',
    url: '/api/v2/promo/revalidate',
    status: 409,
    statusText: 'Conflict',
    durationMs: 112,
    timings: { dns: 0, connect: 0, wait: 98, receive: 14 },
    requestBody: { cartId: 'cart_4821', code: 'SPRING25' },
    responseBody: { error: 'PROMO_LOCK_HELD', retryAfterMs: 150 },
    initiator: 'src/hooks/useCheckout.ts:46',
  }, baseTs + 48_315);

  // Concurrent charge #1 wins (201)
  ring.network({
    method: 'POST',
    url: '/api/v2/checkout/charge',
    status: 201,
    statusText: 'Created',
    durationMs: 412,
    timings: { dns: 4, connect: 10, wait: 368, receive: 30 },
    requestHeaders: {
      'content-type': 'application/json',
      'x-idempotency-key': 'idem_8f3a19c0',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDgyMSIsInJvbGUiOiJjdXN0b21lciJ9.demoSignatureValue99',
    },
    requestBody: { cartId: 'cart_4821', promoCode: 'SPRING25', idempotencyKey: 'idem_8f3a19c0', amountCents: 13800 },
    responseHeaders: { 'x-request-id': 'req_chg_01' },
    responseBody: { orderId: 'ord_99214', chargedCents: 13800, status: 'paid' },
    initiator: 'src/hooks/useCheckout.ts:54',
  }, baseTs + 48_390);

  // Concurrent charge #2 collides (500!)
  ring.network({
    method: 'POST',
    url: '/api/v2/checkout/charge',
    status: 500,
    statusText: 'Internal Server Error',
    durationMs: 186,
    timings: { dns: 0, connect: 0, wait: 169, receive: 17 },
    requestHeaders: {
      'content-type': 'application/json',
      'x-idempotency-key': 'idem_8f3a19c0',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDgyMSIsInJvbGUiOiJjdXN0b21lciJ9.demoSignatureValue99',
      cookie: 'session=sess_99a8b7c6d5e4f3',
    },
    requestBody: { cartId: 'cart_4821', promoCode: 'SPRING25', idempotencyKey: 'idem_8f3a19c0', amountCents: 13800 },
    responseHeaders: { 'x-request-id': 'req_chg_02', 'content-type': 'application/json' },
    responseBody: {
      error: 'UNIQUE_CONSTRAINT_VIOLATION',
      detail: 'duplicate key value violates unique constraint "orders_idempotency_key_idx"',
      requestId: 'req_chg_02',
    },
    initiator: 'src/hooks/useCheckout.ts:54',
    failed: true,
  }, baseTs + 48_465);

  ring.log('error', 'Checkout charge failed with HTTP 500 (req_chg_02) after duplicate idempotencyKey idem_8f3a19c0', {
    source: 'checkout.api',
    status: 500,
    requestId: 'req_chg_02',
  }, baseTs + 48_660);

  // Frame 4: 500 Race error modal
  ring.frame({
    label: 'HTTP 500 error toast',
    route: 'shop.local/checkout',
    badge: '500 ERR',
    badgeColor: '#d97a6c',
    caption: 'Order #99214 succeeded silently, UI renders 500 failure modal',
    dataUrl: makeFrameSvgDataUrl({
      route: 'shop.local/checkout',
      title: 'Checkout · Unexpected Error',
      badge: '500 ERR',
      badgeColor: '#d97a6c',
      lines: [
        { text: 'POST /checkout/charge #1', right: '201 Created', rightColor: '#8fb38f' },
        { text: 'POST /checkout/charge #2', right: '500 Error', rightColor: '#d97a6c', bg: '#382a27' },
      ],
      modal: {
        title: 'Payment failed (500)',
        body1: 'orders_idempotency_key_idx violation',
        body2: 'req_chg_02 · cart_4821 · idem_8f3a19c0',
        cta: 'Retry Payment',
        ctaBg: '#f7f5f0',
      },
      statusBar: 'T-9.7s · unhandled CheckoutRaceError · state desynced',
    }),
  }, baseTs + 48_710);

  ring.error(
    Object.assign(new Error('CheckoutRaceError: duplicate submit returned 500 for idem_8f3a19c0 while ord_99214 was created'), {
      name: 'CheckoutRaceError',
      stack: [
        'CheckoutRaceError: duplicate submit returned 500 for idem_8f3a19c0 while ord_99214 was created',
        '    at handleChargeResponse (src/hooks/useCheckout.ts:62:11)',
        '    at async placeOrder (src/hooks/useCheckout.ts:54:14)',
        '    at async HTMLButtonElement.onClick (src/components/PlaceOrderButton.tsx:19:7)',
      ].join('\n'),
    }),
    {
      component: 'PlaceOrderButton',
      requestId: 'req_chg_02',
      conflictingOrderId: 'ord_99214',
      fatal: true,
    },
    baseTs + 48_740
  );

  // User clicks Retry thinking payment failed
  ring.dom('click', 'button[data-testid="retry-payment-btn"]', { text: 'Retry Payment' }, baseTs + 54_100);

  // Frame 5: Desynced confirmation drawer
  ring.frame({
    label: 'Order state desynced',
    route: 'shop.local/checkout',
    badge: 'DESYNC',
    badgeColor: '#d97a6c',
    caption: 'Cart reads empty after refresh while error banner stays mounted',
    dataUrl: makeFrameSvgDataUrl({
      route: 'shop.local/checkout',
      title: 'Checkout · State Desync',
      badge: 'DESYNC',
      badgeColor: '#d97a6c',
      lines: [
        { text: 'GET /api/v2/cart -> 0 items', color: '#d4a96a', right: '200 OK' },
        { text: 'UI banner: Payment failed', color: '#d97a6c', right: 'stale' },
        { text: 'Server ledger: ord_99214 paid', color: '#8fb38f', right: '$138.00' },
        { text: 'Recommended: lock button + 409 idemp', color: '#dad2c1' },
      ],
      statusBar: 'T-0.2s · capsule frozen · SHA-256 sealed',
    }),
  }, baseTs + 58_200);

  ring.network({
    method: 'GET',
    url: '/api/v2/cart?include=items',
    status: 200,
    statusText: 'OK',
    durationMs: 92,
    timings: { dns: 0, connect: 0, wait: 79, receive: 13 },
    responseBody: { cartId: 'cart_4821', items: 0, completedOrderId: 'ord_99214' },
    initiator: 'src/pages/Checkout.tsx:88',
  }, baseTs + 58_310);

  ring.log('info', 'Capsule auto-frozen on fatal CheckoutRaceError', {
    source: 'repro-capsule',
    windowMs: 60000,
  }, baseTs + 58_420);

  return freezeCapsule(ring, {
    id: 'checkout-500-race',
    title: 'Checkout 500 Double-Submit Race Condition',
    description: 'Applying SPRING25 then double-clicking Place Order within 180ms triggers two concurrent POST /api/v2/checkout/charge calls sharing idem_8f3a19c0. Order ord_99214 succeeds (201) while the duplicate hits a PostgreSQL unique-constraint violation (500) and leaves the checkout UI desynced.',
    createdAt: '2026-12-29T12:00:00.000Z',
    environment: {
      app: 'storefront-web@3.14.2',
      route: '/checkout',
      viewport: '1440x900',
      browser: 'Chromium 134',
      os: 'win32',
      node: process.version,
    },
    git: gitSnapshot,
  });
}

// ── Built-in demo capsule 2: auth-token-expiry-loop ──────────────────────────

export function createAuthLoopDemo() {
  const baseTs = Date.parse('2026-12-29T10:14:00.000Z');
  const ring = new RingBuffer({
    windowMs: 60_000,
    maxEvents: 500,
    clock: () => baseTs + 28_900,
  });

  const gitSnapshot = {
    branch: 'fix/silent-refresh-queue',
    commit: '1a77f0c94be802d331d194e4c70a1b5f90e8aa32',
    dirty: true,
    modifiedFiles: ['src/api/authInterceptor.ts'],
    diffSummary: '+8 -2 across 1 file (clock skew buffer removed)',
    diff: [
      'diff --git a/src/api/authInterceptor.ts b/src/api/authInterceptor.ts',
      '--- a/src/api/authInterceptor.ts',
      '+++ b/src/api/authInterceptor.ts',
      '@@ -18,6 +18,12 @@ export async function refreshIfExpired(token: TokenPair) {',
      '-  const expiresAt = token.exp * 1000 - 30_000;',
      '+  // Missing clock skew margin causes repeated 401 retry storms',
      '+  const expiresAt = token.exp * 1000;',
      '   if (Date.now() < expiresAt) return token.accessToken;',
      '+  if (retryCount > 3) {',
      '+    throw new Error("Refresh loop aborted after 3 retries");',
      '+  }',
      '   return await requestNewAccessToken(token.refreshToken);',
      ' }',
    ].join('\n'),
  };

  ring.git(gitSnapshot, baseTs + 500);

  ring.frame({
    label: 'Dashboard mounted',
    route: 'app.local/workspaces/metrics',
    badge: '200 OK',
    badgeColor: '#8fb38f',
    caption: 'Metrics dashboard loads with token expiring in 2s',
    dataUrl: makeFrameSvgDataUrl({
      route: 'app.local/workspaces/metrics',
      title: 'Workspace Metrics',
      badge: 'JWT 2s',
      badgeColor: '#d4a96a',
      lines: [
        { text: 'Active sessions', right: '1,482' },
        { text: 'p95 API latency', right: '184ms' },
        { text: 'Token TTL remaining', color: '#d4a96a', right: '2s' },
      ],
      statusBar: 'T-28.0s · silent refresh scheduled',
    }),
  }, baseTs + 900);

  ring.network({
    method: 'GET',
    url: '/api/v1/workspaces/metrics?range=24h',
    status: 401,
    statusText: 'Unauthorized',
    durationMs: 64,
    timings: { dns: 0, connect: 0, wait: 56, receive: 8 },
    requestHeaders: { authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3NjY5ODgwMDB9.oldSig12345' },
    responseBody: { error: 'token_expired', serverSkewMs: 4200 },
    initiator: 'src/api/client.ts:44',
  }, baseTs + 8_200);

  ring.log('warn', '401 Unauthorized on /api/v1/workspaces/metrics; invoking refreshIfExpired', { retryCount: 1 }, baseTs + 8_280);

  ring.network({
    method: 'POST',
    url: '/api/v1/auth/refresh',
    status: 200,
    statusText: 'OK',
    durationMs: 144,
    timings: { dns: 0, connect: 0, wait: 129, receive: 15 },
    requestBody: { refresh_token: 'rt_demo_secret_987654321' },
    responseBody: { expiresIn: 3600 },
    initiator: 'src/api/authInterceptor.ts:26',
  }, baseTs + 8_310);

  ring.network({
    method: 'GET',
    url: '/api/v1/workspaces/metrics?range=24h',
    status: 401,
    statusText: 'Unauthorized',
    durationMs: 58,
    timings: { dns: 0, connect: 0, wait: 51, receive: 7 },
    responseBody: { error: 'token_expired', detail: 'nbf/exp clock skew 4.2s' },
    initiator: 'src/api/client.ts:44',
  }, baseTs + 16_450);

  ring.frame({
    label: 'Retry loop aborted',
    route: 'app.local/workspaces/metrics',
    badge: '401 x3',
    badgeColor: '#d97a6c',
    caption: 'Interceptor aborted after 3 consecutive 401 responses',
    dataUrl: makeFrameSvgDataUrl({
      route: 'app.local/workspaces/metrics',
      title: 'Session Interrupted',
      badge: '401 x3',
      badgeColor: '#d97a6c',
      lines: [
        { text: 'GET /workspaces/metrics #1', right: '401', rightColor: '#d97a6c' },
        { text: 'POST /auth/refresh', right: '200', rightColor: '#8fb38f' },
        { text: 'GET /workspaces/metrics #2', right: '401', rightColor: '#d97a6c' },
      ],
      modal: {
        title: 'Refresh loop aborted',
        body1: 'Clock skew margin missing (-30s)',
        body2: '3 retries failed in 16.4s',
        cta: 'Sign In',
        ctaBg: '#f7f5f0',
      },
      statusBar: 'T-0.1s · capsule frozen on AuthRefreshLoopError',
    }),
  }, baseTs + 28_600);

  ring.error(
    Object.assign(new Error('Refresh loop aborted after 3 retries (server clock skew 4200ms)'), {
      name: 'AuthRefreshLoopError',
      stack: [
        'AuthRefreshLoopError: Refresh loop aborted after 3 retries (server clock skew 4200ms)',
        '    at refreshIfExpired (src/api/authInterceptor.ts:24:11)',
        '    at async fetchMetrics (src/api/client.ts:44:9)',
      ].join('\n'),
    }),
    { retryCount: 3, serverSkewMs: 4200 },
    baseTs + 28_800
  );

  return freezeCapsule(ring, {
    id: 'auth-token-expiry-loop',
    title: 'Silent JWT Refresh 401 Retry Loop',
    description: 'Removing the 30-second clock-skew safety margin triggers a 401 retry storm when the API host clock leads the client by 4.2s.',
    createdAt: '2026-12-29T10:15:00.000Z',
    environment: {
      app: 'console-web@2.8.0',
      route: '/workspaces/metrics',
      viewport: '1440x900',
      browser: 'Chromium 134',
      os: 'win32',
      node: process.version,
    },
    git: gitSnapshot,
  });
}

export function getBuiltinDemos() {
  return [createCheckoutRaceDemo(), createAuthLoopDemo()];
}

export function getDemoById(id) {
  return getBuiltinDemos().find((c) => c.id === id) || null;
}
