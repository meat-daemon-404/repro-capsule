#!/usr/bin/env node
/**
 * repro-capsule CLI — zero-dependency forensic bug ring-buffer toolkit.
 * Commands: serve, demo, freeze, verify, export, list, mcp, help
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  freezeCapsule,
  getBuiltinDemos,
  getDemoById,
  loadCapsule,
  loadCapsulesFromDir,
  saveCapsule,
  verifyCapsule,
} from './core/capsule.js';
import { importHarFile } from './core/har_importer.js';
import { importCurlFile, importFetchFile } from './core/curl_fetch.js';
import { redactWithAuditLedger } from './core/redactor.js';
import { diffCapsulesHttp, renderReplayDiffHtml } from './core/replay_diff.js';
import { generateReproTicket, startMcpStdioServer } from './core/mcp_export.js';
import { createRegistry, createServer } from './server.js';

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const eq = key.indexOf('=');
      if (eq !== -1) {
        flags[key.slice(0, eq)] = key.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        flags[key] = argv[i + 1];
        i += 1;
      } else {
        flags[key] = true;
      }
    } else if (token === '-h') {
      flags.help = true;
    } else {
      positionals.push(token);
    }
  }
  return { positionals, flags };
}

function printHelp() {
  process.stdout.write(`repro-capsule — local-first ShadowPlay bug ring buffer & forensic bundle exporter

Usage:
  node src/cli.js serve      [--port 4317] [--host 127.0.0.1] [--dir ./artifacts] [--no-demo]
  node src/cli.js demo       [--id checkout-500-race] [--out ./artifacts/checkout-500-race.capsule.json]
  node src/cli.js freeze     --input <events.json> --out <file.capsule.json> [--title "..."] [--window-ms 60000]
  node src/cli.js import-har   <file.har> --out <file.capsule.json> [--include-static] [--id "..."] [--title "..."]
  node src/cli.js import-curl  <file.sh>  --out <file.capsule.json> [--id "..."] [--title "..."]
  node src/cli.js import-fetch <file.js>  --out <file.capsule.json> [--id "..."] [--title "..."]
  node src/cli.js redact       <input.json> [--out <clean.json>] [--ledger] [--no-pii]
  node src/cli.js replay-diff  <base> <candidate> [--format html|json] [--out <report.html>]
  node src/cli.js verify       <file.capsule.json>
  node src/cli.js export       <file.capsule.json|demo-id> [--format markdown|playwright|playwright-mock|curl|fetch|postman|openapi|graphql] [--out <path>]
  node src/cli.js list       [--dir ./artifacts] [--no-demo]
  node src/cli.js mcp        [--dir ./artifacts] [--no-demo]
`);
}

function resolveCapsuleInput(target) {
  if (!target) throw new Error('Missing capsule path or built-in demo ID');
  if (fs.existsSync(target)) {
    return loadCapsule(target);
  }
  const demo = getDemoById(target);
  if (demo) return demo;
  throw new Error(`Capsule not found: ${target}`);
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  const cmd = positionals[0] || 'help';

  if (flags.help || cmd === 'help') {
    printHelp();
    return;
  }

  if (cmd === 'serve') {
    const port = flags.port !== undefined ? Number(flags.port) : 4317;
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`Invalid --port value: ${flags.port} (expected integer 0-65535)`);
    }
    const host = String(flags.host || '127.0.0.1');
    const capsuleDir = flags.dir ? path.resolve(String(flags.dir)) : path.resolve('artifacts');
    const includeDemos = !flags['no-demo'];
    const { server, registry } = createServer({ capsuleDir, includeDemos });

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, resolve);
    });

    server.on('error', (err) => {
      process.stderr.write(`Server error: ${err.message}\n`);
    });

    const address = server.address();
    process.stdout.write(
      `repro-capsule viewer running at http://${host}:${address.port} (${registry.list().length} capsule(s) loaded)\n`
    );
    return;
  }

  if (cmd === 'demo') {
    const id = String(flags.id || 'checkout-500-race');
    const demo = getDemoById(id);
    if (!demo) {
      const avail = getBuiltinDemos().map((d) => d.id).join(', ');
      throw new Error(`Unknown demo ID "${id}". Available: ${avail}`);
    }
    const outPath = String(flags.out || path.join('artifacts', `${id}.capsule.json`));
    const saved = saveCapsule(demo, outPath);
    process.stdout.write(
      `Wrote ${saved}\n` +
      `  id: ${demo.id}\n` +
      `  events: ${demo.summary.eventCount} | frames: ${demo.summary.frameCount} | redacted: ${demo.redaction.count}\n` +
      `  sha256: ${demo.integrity.sha256}\n`
    );
    return;
  }

  if (cmd === 'freeze') {
    const input = flags.input;
    const out = flags.out;
    if (!input || !out) {
      throw new Error('freeze requires --input <events.json> and --out <file.capsule.json>');
    }
    const raw = JSON.parse(fs.readFileSync(path.resolve(String(input)), 'utf8'));
    const events = Array.isArray(raw) ? raw : raw.events || [];
    const capsule = freezeCapsule(events, {
      id: flags.id ? String(flags.id) : undefined,
      title: flags.title ? String(flags.title) : raw.title || 'Frozen Bug Capsule',
      description: raw.description || '',
      windowMs: flags['window-ms'] ? Number(flags['window-ms']) : raw.windowMs || 60_000,
      environment: raw.environment,
      git: raw.git,
    });
    const saved = saveCapsule(capsule, String(out));
    process.stdout.write(
      `Froze ${saved} (${capsule.summary.eventCount} events, ${capsule.redaction.count} redacted, sha256=${capsule.integrity.sha256})\n`
    );
    return;
  }

  if (cmd === 'import-har') {
    const harPath = positionals[1] || flags.input;
    const out = flags.out;
    if (!harPath || !out) {
      throw new Error('import-har requires <file.har> and --out <file.capsule.json>');
    }
    const { capsule, importStats } = importHarFile(String(harPath), {
      id: flags.id ? String(flags.id) : undefined,
      title: flags.title ? String(flags.title) : undefined,
      includeStatic: Boolean(flags['include-static']),
      windowMs: flags['window-ms'] ? Number(flags['window-ms']) : undefined,
    });
    const saved = saveCapsule(capsule, String(out));
    process.stdout.write(
      `Imported HAR -> ${saved}\n` +
      `  id: ${capsule.id}\n` +
      `  entries: ${importStats.imported}/${importStats.totalEntries} (skipped static: ${importStats.skippedStatic}, failed: ${importStats.failedRequests}, redacted: ${capsule.redaction.count})\n` +
      `  sha256: ${capsule.integrity.sha256}\n`
    );
    return;
  }

  if (cmd === 'import-curl' || cmd === 'import-fetch') {
    const inputPath = positionals[1] || flags.input;
    const out = flags.out;
    if (!inputPath || !out) {
      throw new Error(`${cmd} requires <file> and --out <file.capsule.json>`);
    }
    const opts = {
      id: flags.id ? String(flags.id) : undefined,
      title: flags.title ? String(flags.title) : undefined,
    };
    const { capsule, importedCount } = cmd === 'import-curl'
      ? importCurlFile(String(inputPath), opts)
      : importFetchFile(String(inputPath), opts);
    const saved = saveCapsule(capsule, String(out));
    process.stdout.write(
      `Imported ${importedCount} request(s) -> ${saved} (redacted: ${capsule.redaction.count}, sha256=${capsule.integrity.sha256})\n`
    );
    return;
  }

  if (cmd === 'redact') {
    const inputPath = positionals[1] || flags.input;
    if (!inputPath) throw new Error('redact requires <input.json>');
    const raw = JSON.parse(fs.readFileSync(path.resolve(String(inputPath)), 'utf8'));
    const result = redactWithAuditLedger(raw, { includePii: !flags['no-pii'] });
    const output = flags.ledger
      ? JSON.stringify({ summary: result.summary, ledger: result.ledger, data: result.value }, null, 2)
      : JSON.stringify(result.value, null, 2);
    if (flags.out) {
      const abs = path.resolve(String(flags.out));
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, `${output}\n`, 'utf8');
      process.stdout.write(`Redacted ${result.count} item(s) across ${result.summary.totalPaths} path(s) -> ${abs}\n`);
    } else {
      process.stdout.write(`${output}\n`);
    }
    return;
  }

  if (cmd === 'replay-diff') {
    const baseCap = resolveCapsuleInput(positionals[1]);
    const candCap = resolveCapsuleInput(positionals[2]);
    const format = String(flags.format || 'html').toLowerCase();
    if (format !== 'html' && format !== 'json') {
      throw new Error(`Unsupported --format "${format}". Expected html or json.`);
    }
    const diff = diffCapsulesHttp(baseCap, candCap);
    const content = format === 'json'
      ? `${JSON.stringify(diff, null, 2)}\n`
      : renderReplayDiffHtml(diff);
    if (flags.out) {
      const abs = path.resolve(String(flags.out));
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, 'utf8');
      process.stdout.write(`Wrote ${format} replay diff (${diff.summary.totalPairs} pairs) -> ${abs}\n`);
    } else {
      process.stdout.write(content);
    }
    return;
  }

  if (cmd === 'verify') {
    const target = positionals[1];
    if (!target) throw new Error('verify requires <file.capsule.json>');
    let capsule;
    try {
      capsule = loadCapsule(target);
    } catch (err) {
      throw new Error(`Failed to read or parse capsule "${target}": ${err.message}`);
    }
    const result = verifyCapsule(capsule);
    process.stdout.write(`${JSON.stringify({ id: capsule?.id ?? null, ...result }, null, 2)}\n`);
    if (!result.valid) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'export') {
    const target = positionals[1];
    const capsule = resolveCapsuleInput(target);
    const format = String(flags.format || 'markdown').toLowerCase();
    if (!['markdown', 'playwright', 'playwright-mock', 'curl', 'fetch', 'postman', 'openapi', 'graphql'].includes(format)) {
      throw new Error(`Unsupported --format "${format}". Expected markdown, playwright, playwright-mock, curl, fetch, postman, openapi, or graphql.`);
    }
    const content = generateReproTicket(capsule, {
      format,
      baseUrl: flags['base-url'] ? String(flags['base-url']) : 'http://localhost:3000',
    });
    if (flags.out) {
      const abs = path.resolve(String(flags.out));
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, 'utf8');
      process.stdout.write(`Exported ${format} repro to ${abs}\n`);
    } else {
      process.stdout.write(content);
    }
    return;
  }

  if (cmd === 'list') {
    const capsuleDir = flags.dir ? path.resolve(String(flags.dir)) : path.resolve('artifacts');
    const includeDemos = !flags['no-demo'];
    const registry = createRegistry({ capsuleDir, includeDemos });
    const rows = registry.listSummaries();
    process.stdout.write(`${JSON.stringify({ count: rows.length, capsules: rows }, null, 2)}\n`);
    return;
  }

  if (cmd === 'mcp') {
    const capsuleDir = flags.dir ? path.resolve(String(flags.dir)) : path.resolve('artifacts');
    const includeDemos = !flags['no-demo'];
    const registry = createRegistry({ capsuleDir, includeDemos });
    // Also discover any newly added files dynamically on call if dir exists.
    startMcpStdioServer(() => {
      const disk = loadCapsulesFromDir(capsuleDir).map((i) => i.capsule);
      const map = new Map();
      for (const c of registry.list()) map.set(c.id, c);
      for (const c of disk) map.set(c.id, c);
      return [...map.values()];
    });
    return;
  }

  throw new Error(`Unknown command: ${cmd}. Run with --help for usage.`);
}

main().catch((err) => {
  process.stderr.write(`Error: ${err.message}\n`);
  process.exitCode = 1;
});
