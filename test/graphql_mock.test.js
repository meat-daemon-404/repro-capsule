import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { freezeCapsule, getDemoById } from '../src/core/capsule.js';
import {
  extractGraphqlOperations,
  generatePlaywrightMockScript,
  parseGraphqlOperation,
  redactGraphqlPayload,
} from '../src/core/graphql_mock.js';
import { createMcpHandlers, generateReproTicket, handleJsonRpcRequest } from '../src/core/mcp_export.js';
import { RingBuffer } from '../src/core/ring_buffer.js';
import { createServer } from '../src/server.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

test('parseGraphqlOperation parses named query, variable definitions, and root fields ignoring comments/strings/args', () => {
  const payload = {
    query: `
      # Fetch current cart summary
      query GetCart($cartId: ID!, $limit: Int = 10, $includeMeta: Boolean) {
        cart(id: $cartId, note: "discount: { notAField }") {
          id
          total
        }
        promo: activePromotions(limit: $limit) {
          code
        }
      }
    `,
    variables: { cartId: 'cart_4821', limit: 5, includeMeta: true },
  };
  const parsed = parseGraphqlOperation(payload);
  assert.equal(parsed.type, 'query');
  assert.equal(parsed.operationName, 'GetCart');
  assert.deepEqual(parsed.rootFields, ['cart', 'activePromotions']);
  assert.deepEqual(parsed.variableDefinitions, [
    { name: 'cartId', type: 'ID!', required: true, defaultValue: null },
    { name: 'limit', type: 'Int', required: false, defaultValue: '10' },
    { name: 'includeMeta', type: 'Boolean', required: false, defaultValue: null },
  ]);
  assert.equal(parsed.redactionCount, 0);
  assert.equal(parsed.variables.cartId, 'cart_4821');
});

test('parseGraphqlOperation parses anonymous query and redacts secret variables by default', () => {
  const payload = JSON.stringify({
    query: 'mutation ($input: LoginInput!) { login(input: $input) { token } }',
    variables: {
      input: {
        username: 'alice',
        password: 'super-secret-password-99',
        apiKey: 'sk-live_abcdefghijklmno123456',
      },
    },
  });
  const parsed = parseGraphqlOperation(payload);
  assert.equal(parsed.type, 'mutation');
  assert.equal(parsed.operationName, 'AnonymousOperation');
  assert.deepEqual(parsed.rootFields, ['login']);
  assert.ok(parsed.redactionCount >= 2);
  const serialized = JSON.stringify(parsed.variables);
  assert.ok(!serialized.includes('super-secret-password-99'));
  assert.ok(!serialized.includes('sk-live_abcdefghijklmno123456'));
});

test('parseGraphqlOperation respects includePii flag and rejects invalid/empty payloads', () => {
  assert.equal(parseGraphqlOperation(null), null);
  assert.equal(parseGraphqlOperation({}), null);
  assert.equal(parseGraphqlOperation({ query: '   ' }), null);

  const payload = {
    query: 'mutation UpdateProfile($email: String!) { updateProfile(email: $email) { ok } }',
    variables: { email: 'alice@example.com' },
  };
  const withoutPii = parseGraphqlOperation(payload, { includePii: false });
  assert.equal(withoutPii.variables.email, 'alice@example.com');

  const withPii = parseGraphqlOperation(payload, { includePii: true });
  assert.ok(withPii.redactionCount >= 1);
  assert.ok(!JSON.stringify(withPii.variables).includes('alice@example.com'));
});

test('extractGraphqlOperations handles single and batched arrays with response errors and counters', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 20_000 });
  rb.network({
    method: 'POST',
    url: '/api/graphql',
    status: 200,
    durationMs: 44,
    requestBody: {
      operationName: 'Me',
      query: 'query Me { viewer { id } }',
      variables: { token: 'secret-tok-12345678' },
    },
    responseBody: { data: { viewer: { id: 'u1' } } },
  }, 1_000);
  rb.network({
    method: 'POST',
    url: '/graphql',
    status: 200,
    durationMs: 120,
    requestBody: [
      {
        operationName: 'ChargeOrder',
        query: 'mutation ChargeOrder($id: ID!) { chargeOrder(id: $id) { ok } }',
        variables: { id: 'ord_1', password: 'pw_secret_value' },
      },
      {
        operationName: 'WatchCart',
        query: 'subscription WatchCart { cartUpdated { id } }',
        variables: {},
      },
    ],
    responseBody: [
      { errors: [{ message: 'Idempotency conflict' }] },
      { data: { cartUpdated: { id: 'c1' } } },
    ],
  }, 2_000);
  rb.network({
    method: 'GET',
    url: '/api/health',
    status: 200,
    durationMs: 5,
  }, 3_000);

  const frozen = freezeCapsule(rb, { id: 'gql-batch' });
  const summary = extractGraphqlOperations(frozen);
  assert.equal(summary.count, 3);
  assert.equal(summary.withErrors, 1);
  // Already redacted during freezeCapsule, so zero raw secrets remain
  assert.ok(!JSON.stringify(summary.operations).includes('secret-tok-12345678'));
  assert.ok(!JSON.stringify(summary.operations).includes('pw_secret_value'));
  assert.deepEqual(summary.byType, { query: 1, mutation: 1, subscription: 1 });
  assert.equal(summary.operations[1].isBatched, true);
  assert.equal(summary.operations[1].hasGraphqlErrors, true);
  assert.deepEqual(summary.operations[1].graphqlErrors, ['Idempotency conflict']);
  assert.equal(summary.operations[2].hasGraphqlErrors, false);

  // Also verify extractGraphqlOperations redacts raw (unfrozen) variable secrets directly
  const rawSummary = extractGraphqlOperations({
    events: [
      {
        seq: 1,
        ts: 1000,
        type: 'network',
        data: {
          url: '/graphql',
          status: 200,
          durationMs: 12,
          requestBody: {
            query: 'mutation Login($password: String!, $token: String!) { login(password: $password, token: $token) { ok } }',
            variables: { password: 'pw_raw_value_1', token: 'tok_raw_value_2' },
          },
        },
      },
    ],
  });
  assert.ok(rawSummary.redactedVariablesTotal >= 2);
  assert.ok(!JSON.stringify(rawSummary.operations[0].variables).includes('pw_raw_value_1'));
  assert.ok(!JSON.stringify(rawSummary.operations[0].variables).includes('tok_raw_value_2'));
});

test('redactGraphqlPayload scrubs string, object, and batched payloads while preserving query structure', () => {
  const objRes = redactGraphqlPayload({
    query: 'mutation Auth($secret: String!) { auth(key: "Bearer abcdefghijklmnop", secret: $secret) { ok } }',
    variables: { secret: 'top-secret', email: 'bob@example.com' },
  });
  assert.ok(objRes.count >= 3);
  assert.ok(objRes.value.query.includes('mutation Auth($secret: String!)'));
  assert.ok(!objRes.value.query.includes('abcdefghijklmnop'));
  assert.ok(!JSON.stringify(objRes.value.variables).includes('top-secret'));
  assert.ok(!JSON.stringify(objRes.value.variables).includes('bob@example.com'));

  const strRes = redactGraphqlPayload(JSON.stringify([
    { query: 'query A { ping }', variables: { access_token: 'tok_abcdef123456' } },
  ]));
  assert.equal(typeof strRes.value, 'string');
  assert.ok(!strRes.value.includes('tok_abcdef123456'));
  assert.ok(JSON.parse(strRes.value)[0].query.includes('query A'));

  const badRes = redactGraphqlPayload('not-json');
  assert.equal(badRes.value, 'not-json');
  assert.equal(badRes.count, 0);
});

test('generatePlaywrightMockScript builds ordered MOCK_QUEUES, strips hop-by-hop headers, and passes node --check', () => {
  const demo = getDemoById('checkout-500-race');
  const script = generatePlaywrightMockScript(demo, { baseUrl: 'http://localhost:4000/' });

  assert.ok(script.includes("import { test, expect } from '@playwright/test';"));
  assert.ok(script.includes('const MOCK_QUEUES = '));
  assert.ok(script.includes("await page.goto(\"http://localhost:4000"));
  assert.ok(script.includes('page.route(\'**/*\''));
  assert.ok(script.includes('expect(failedResponses.some((r) => r.status === 500)).toBeTruthy();'));

  // Extract MOCK_QUEUES JSON and verify 201 -> 500 ordering on double-submit endpoint
  const m = script.match(/const MOCK_QUEUES = (\{[\s\S]*?\n\});/);
  assert.ok(m, 'MOCK_QUEUES literal should be present');
  const queues = JSON.parse(m[1]);
  const chargeQueue = queues['POST /api/v2/checkout/charge'];
  assert.ok(Array.isArray(chargeQueue) && chargeQueue.length >= 2);
  assert.deepEqual(chargeQueue.map((entry) => entry.status), [201, 500]);

  for (const entries of Object.values(queues)) {
    for (const entry of entries) {
      const headerKeys = Object.keys(entry.headers).map((k) => k.toLowerCase());
      assert.ok(!headerKeys.includes('content-length'));
      assert.ok(!headerKeys.includes('content-encoding'));
      assert.ok(!headerKeys.includes('transfer-encoding'));
    }
  }

  // Syntax check generated ESM script with node --check
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-mock-'));
  try {
    const out = path.join(tmp, 'mock.spec.mjs');
    fs.writeFileSync(out, script, 'utf8');
    const check = spawnSync(process.execPath, ['--check', out], { encoding: 'utf8' });
    assert.equal(check.status, 0, check.stderr);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('generatePlaywrightMockScript strips hop-by-hop headers explicitly and replays DOM steps', () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 10_000 });
  rb.network({
    method: 'POST',
    url: 'https://app.local/api/submit',
    status: 503,
    durationMs: 88,
    responseHeaders: {
      'content-length': '999',
      'content-encoding': 'gzip',
      'transfer-encoding': 'chunked',
      'x-request-id': 'req_1',
    },
    responseBody: { error: 'busy' },
  }, 1_000);
  rb.dom('input', '#coupon', { value: 'SAVE10' }, 1_100);
  rb.dom('click', '#pay-btn', {}, 1_300);

  const script = generatePlaywrightMockScript(freezeCapsule(rb, { id: 'dom-hop' }));
  assert.ok(script.includes('page.locator("#coupon").fill("SAVE10")'));
  assert.ok(script.includes('page.locator("#pay-btn").click()'));
  assert.ok(script.includes('waitForTimeout(200)'));
  assert.ok(!script.includes('"content-length"'));
  assert.ok(!script.includes('"content-encoding"'));
  assert.ok(!script.includes('"transfer-encoding"'));
  assert.ok(script.includes('"x-request-id": "req_1"'));
});

test('extractGraphqlOperations and generatePlaywrightMockScript handle empty capsules cleanly', () => {
  const empty = freezeCapsule([], { id: 'empty-gql' });
  const gql = extractGraphqlOperations(empty);
  assert.equal(gql.count, 0);
  assert.equal(gql.withErrors, 0);
  assert.deepEqual(gql.byType, { query: 0, mutation: 0, subscription: 0 });
  assert.deepEqual(gql.operations, []);

  const mock = generatePlaywrightMockScript(empty);
  assert.ok(mock.includes('const MOCK_QUEUES = {};'));
  assert.ok(mock.includes('expect(failedResponses).toHaveLength(0);'));
});

test('generateReproTicket supports playwright-mock and graphql formats', () => {
  const demo = getDemoById('checkout-500-race');
  const mockText = generateReproTicket(demo, { format: 'playwright-mock' });
  assert.ok(mockText.includes('MOCK_QUEUES'));
  assert.ok(mockText.includes('page.route'));

  const gqlJson = JSON.parse(generateReproTicket(demo, { format: 'graphql' }));
  assert.equal(gqlJson.count, 0);
  assert.deepEqual(gqlJson.operations, []);
});

test('MCP export_repro_script supports playwright-mock and graphql', () => {
  const handlers = createMcpHandlers(() => [getDemoById('checkout-500-race')]);
  const r1 = handleJsonRpcRequest(
    {
      jsonrpc: '2.0',
      id: 31,
      method: 'tools/call',
      params: { name: 'export_repro_script', arguments: { capsule_id: 'checkout-500-race', format: 'playwright-mock' } },
    },
    handlers
  );
  assert.ok(!r1.result.isError);
  assert.ok(r1.result.structuredContent.content.includes('MOCK_QUEUES'));

  const r2 = handleJsonRpcRequest(
    {
      jsonrpc: '2.0',
      id: 32,
      method: 'tools/call',
      params: { name: 'export_repro_script', arguments: { capsule_id: 'checkout-500-race', format: 'graphql' } },
    },
    handlers
  );
  assert.ok(!r2.result.isError);
  assert.equal(JSON.parse(r2.result.structuredContent.content).count, 0);
});

test('CLI export --format playwright-mock and --format graphql write valid artifacts', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-gql-cli-'));
  try {
    const mOut = path.join(tmp, 'checkout.mock.spec.mjs');
    const gOut = path.join(tmp, 'checkout.graphql.json');

    const r1 = spawnSync(
      process.execPath,
      [CLI_PATH, 'export', 'checkout-500-race', '--format', 'playwright-mock', '--out', mOut],
      { encoding: 'utf8' }
    );
    assert.equal(r1.status, 0, r1.stderr);
    const mockCode = fs.readFileSync(mOut, 'utf8');
    assert.ok(mockCode.includes('MOCK_QUEUES'));
    const chk = spawnSync(process.execPath, ['--check', mOut], { encoding: 'utf8' });
    assert.equal(chk.status, 0, chk.stderr);

    const r2 = spawnSync(
      process.execPath,
      [CLI_PATH, 'export', 'checkout-500-race', '--format', 'graphql', '--out', gOut],
      { encoding: 'utf8' }
    );
    assert.equal(r2.status, 0, r2.stderr);
    assert.equal(JSON.parse(fs.readFileSync(gOut, 'utf8')).count, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('HTTP server exposes /api/capsules/:id/playwright-mock, /graphql, and /ticket?format=playwright-mock|graphql', async () => {
  const rb = new RingBuffer({ windowMs: 60_000, clock: () => 5_000 });
  rb.network({
    method: 'POST',
    url: '/graphql',
    status: 200,
    durationMs: 32,
    requestBody: {
      operationName: 'SaveCard',
      query: 'mutation SaveCard($email: String!) { saveCard(email: $email) { ok } }',
      variables: { email: 'user@example.com', password: 'pw_should_redact' },
    },
    responseBody: { data: { saveCard: { ok: true } } },
  }, 1_000);
  const gqlCapsule = freezeCapsule(rb, { id: 'gql-server-test' });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'repro-gql-srv-'));
  fs.writeFileSync(path.join(tmp, 'gql-server-test.capsule.json'), JSON.stringify(gqlCapsule), 'utf8');

  const { server } = createServer({ includeDemos: true, capsuleDir: tmp });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    const mockRes = await fetch(`${baseUrl}/api/capsules/checkout-500-race/playwright-mock`);
    assert.equal(mockRes.status, 200);
    assert.ok((mockRes.headers.get('content-disposition') || '').includes('checkout-500-race.mock.spec.mjs'));
    assert.ok((await mockRes.text()).includes('MOCK_QUEUES'));

    const gqlRes = await fetch(`${baseUrl}/api/capsules/gql-server-test/graphql`);
    assert.equal(gqlRes.status, 200);
    const gqlBody = await gqlRes.json();
    assert.equal(gqlBody.count, 1);
    assert.equal(gqlBody.operations[0].variables.email, 'user@example.com');

    const gqlPiiRes = await fetch(`${baseUrl}/api/capsules/gql-server-test/graphql?includePii=true`);
    assert.equal(gqlPiiRes.status, 200);
    const gqlPiiBody = await gqlPiiRes.json();
    assert.ok(!JSON.stringify(gqlPiiBody.operations[0].variables).includes('user@example.com'));

    const tMock = await fetch(`${baseUrl}/api/capsules/checkout-500-race/ticket?format=playwright-mock`).then((r) => r.text());
    assert.ok(tMock.includes('MOCK_QUEUES'));
    const tGql = await fetch(`${baseUrl}/api/capsules/gql-server-test/ticket?format=graphql`).then((r) => r.json());
    assert.equal(tGql.count, 1);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
