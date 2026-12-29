import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getBuiltinDemos } from '../src/core/capsule.js';
import {
  MCP_TOOLS,
  createMcpHandlers,
  generateCurlScript,
  generatePlaywrightScript,
  generateReproTicket,
  handleJsonRpcRequest,
} from '../src/core/mcp_export.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(TEST_DIR, '..', 'src', 'cli.js');

test('generates markdown ticket, Playwright spec, and curl script', () => {
  const demo = getBuiltinDemos()[0];

  const md = generateReproTicket(demo, { format: 'markdown' });
  assert.ok(md.includes('# Bug Report: Checkout 500 Double-Submit Race Condition'));
  assert.ok(md.includes('VERIFIED'));
  assert.ok(md.includes('/api/v2/checkout/charge'));
  assert.ok(md.includes('```javascript'));
  assert.ok(md.includes('```bash'));
  assert.ok(md.includes('```diff'));

  const pw = generatePlaywrightScript(demo);
  assert.ok(pw.includes("import { test, expect } from '@playwright/test'"));
  assert.ok(pw.includes('place-order-btn'));
  assert.ok(pw.includes('r.status === 500'));

  const curl = generateCurlScript(demo);
  assert.ok(curl.startsWith('#!/usr/bin/env bash'));
  assert.ok(curl.includes('POST "${BASE_URL}/api/v2/checkout/charge"'));
  assert.ok(!curl.includes('demoSignatureValue99'));
});

test('MCP JSON-RPC handlers support initialize, tools/list, and all 4 tools', () => {
  const handlers = createMcpHandlers(() => getBuiltinDemos());

  const init = handleJsonRpcRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' }, handlers);
  assert.equal(init.result.serverInfo.name, 'repro-capsule');

  assert.equal(
    handleJsonRpcRequest({ jsonrpc: '2.0', method: 'notifications/initialized' }, handlers),
    null
  );

  const list = handleJsonRpcRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, handlers);
  assert.deepEqual(
    list.result.tools.map((t) => t.name),
    MCP_TOOLS.map((t) => t.name)
  );
  assert.equal(list.result.tools.length, 4);

  const caps = handleJsonRpcRequest(
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'list_capsules', arguments: {} } },
    handlers
  );
  assert.equal(caps.result.structuredContent.count, 2);

  const sum = handleJsonRpcRequest(
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'get_capsule_summary', arguments: { capsule_id: 'checkout-500-race' } },
    },
    handlers
  );
  assert.equal(sum.result.structuredContent.integrity.valid, true);
  assert.ok(sum.result.structuredContent.failedNetwork.length >= 2);

  const query = handleJsonRpcRequest(
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'query_capsule_events',
        arguments: { capsule_id: 'checkout-500-race', type: 'network', status_min: 500 },
      },
    },
    handlers
  );
  assert.equal(query.result.structuredContent.total, 1);
  assert.equal(query.result.structuredContent.events[0].data.status, 500);

  const exp = handleJsonRpcRequest(
    {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'export_repro_script', arguments: { capsule_id: 'checkout-500-race', format: 'playwright' } },
    },
    handlers
  );
  assert.ok(exp.result.structuredContent.content.includes('@playwright/test'));

  const missing = handleJsonRpcRequest(
    {
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'get_capsule_summary', arguments: { capsule_id: 'nope' } },
    },
    handlers
  );
  assert.equal(missing.result.isError, true);

  const badMethod = handleJsonRpcRequest({ jsonrpc: '2.0', id: 8, method: 'unknown/method' }, handlers);
  assert.equal(badMethod.error.code, -32601);
});

test('MCP stdio CLI subprocess responds over newline-delimited JSON-RPC', async () => {
  const child = spawn(process.execPath, [CLI_PATH, 'mcp'], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses = [];
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk.toString('utf8'); });

  const done = new Promise((resolve, reject) => {
    let buffer = '';
    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.trim()) continue;
        responses.push(JSON.parse(line));
        if (responses.length >= 2) {
          child.stdin.end();
          resolve();
        }
      }
    });
    child.on('error', reject);
  });

  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'initialize' })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tools/list' })}\n`);

  await done;
  await new Promise((r) => child.once('close', r));

  assert.equal(stderr, '');
  assert.equal(responses[0].id, 10);
  assert.equal(responses[0].result.serverInfo.name, 'repro-capsule');
  assert.equal(responses[1].id, 11);
  assert.equal(responses[1].result.tools.length, 4);
});
