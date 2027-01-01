/**
 * Side-by-side HTTP replay diff engine and zero-CDN Warp-styled HTML report generator.
 * Compares baseline vs candidate capsules request-by-request (status regressions,
 * latency deltas, header/body field diffs) with inline SVG timing comparisons.
 */

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function normalizeEndpointKey(ev) {
  const d = ev?.data || {};
  const method = String(d.method || 'GET').toUpperCase();
  const rawUrl = String(d.url || '/');
  const q = rawUrl.indexOf('?');
  const pathname = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
  return `${method} ${pathname}`;
}

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx]);
}

function diffFlatObjects(a, b, prefix = '') {
  const diffs = [];
  const objA = a && typeof a === 'object' && !Array.isArray(a) ? a : {};
  const objB = b && typeof b === 'object' && !Array.isArray(b) ? b : {};
  const keys = Array.from(new Set([...Object.keys(objA), ...Object.keys(objB)])).sort();

  for (const k of keys) {
    const p = prefix ? `${prefix}.${k}` : k;
    const hasA = Object.hasOwn(objA, k);
    const hasB = Object.hasOwn(objB, k);
    if (hasA && !hasB) {
      diffs.push({ kind: 'removed', path: p, before: objA[k], after: undefined });
    } else if (!hasA && hasB) {
      diffs.push({ kind: 'added', path: p, before: undefined, after: objB[k] });
    } else if (JSON.stringify(objA[k]) !== JSON.stringify(objB[k])) {
      if (
        objA[k] && typeof objA[k] === 'object' && !Array.isArray(objA[k]) &&
        objB[k] && typeof objB[k] === 'object' && !Array.isArray(objB[k])
      ) {
        diffs.push(...diffFlatObjects(objA[k], objB[k], p));
      } else {
        diffs.push({ kind: 'changed', path: p, before: objA[k], after: objB[k] });
      }
    }
  }
  return diffs;
}

/**
 * Compare HTTP requests across two capsules (`baseline` vs `candidate`).
 * @param {object} baseline
 * @param {object} candidate
 */
export function diffCapsulesHttp(baseline, candidate) {
  const baseReqs = (Array.isArray(baseline?.events) ? baseline.events : []).filter((e) => e && e.type === 'network');
  const candReqs = (Array.isArray(candidate?.events) ? candidate.events : []).filter((e) => e && e.type === 'network');

  const candBuckets = new Map();
  for (const ev of candReqs) {
    const key = normalizeEndpointKey(ev);
    if (!candBuckets.has(key)) candBuckets.set(key, []);
    candBuckets.get(key).push(ev);
  }

  const pairs = [];
  const consumed = new Set();

  for (const bEv of baseReqs) {
    const key = normalizeEndpointKey(bEv);
    const bucket = candBuckets.get(key) || [];
    const cEv = bucket.shift() || null;
    if (cEv) consumed.add(cEv.seq);

    const bStatus = Number(bEv.data?.status || 0);
    const cStatus = cEv ? Number(cEv.data?.status || 0) : null;
    const bDur = Math.round(Number(bEv.data?.durationMs || 0));
    const cDur = cEv ? Math.round(Number(cEv.data?.durationMs || 0)) : null;

    let outcome = 'unchanged';
    if (!cEv) {
      outcome = 'removed';
    } else if (cStatus !== bStatus) {
      if ((bStatus < 400 && cStatus >= 400) || (bStatus >= 400 && bStatus < 500 && cStatus >= 500)) {
        outcome = 'status-regression';
      } else if (bStatus >= 400 && cStatus < 400) {
        outcome = 'status-fixed';
      } else {
        outcome = 'status-changed';
      }
    } else if (bDur > 0 && cDur !== null && cDur > bDur * 1.2 && cDur - bDur >= 20) {
      outcome = 'latency-regression';
    } else if (bDur > 0 && cDur !== null && cDur < bDur * 0.8 && bDur - cDur >= 20) {
      outcome = 'latency-improved';
    }

    const headerDiffs = cEv ? diffFlatObjects(bEv.data?.responseHeaders, cEv.data?.responseHeaders) : [];
    const bodyDiffs = cEv
      ? (typeof bEv.data?.responseBody === 'object' && typeof cEv.data?.responseBody === 'object'
        ? diffFlatObjects(bEv.data?.responseBody, cEv.data?.responseBody)
        : (JSON.stringify(bEv.data?.responseBody) !== JSON.stringify(cEv.data?.responseBody)
          ? [{ kind: 'changed', path: '$body', before: bEv.data?.responseBody, after: cEv.data?.responseBody }]
          : []))
      : [];

    if (outcome === 'unchanged' && (headerDiffs.length > 0 || bodyDiffs.length > 0)) {
      outcome = 'payload-changed';
    }

    pairs.push({
      key,
      method: bEv.data?.method || 'GET',
      url: bEv.data?.url || '/',
      candidateUrl: cEv?.data?.url || null,
      outcome,
      baseline: { status: bStatus, durationMs: bDur, responseBody: bEv.data?.responseBody ?? null, responseHeaders: bEv.data?.responseHeaders || {} },
      candidate: cEv
        ? { status: cStatus, durationMs: cDur, responseBody: cEv.data?.responseBody ?? null, responseHeaders: cEv.data?.responseHeaders || {} }
        : null,
      latencyDeltaMs: cDur !== null ? cDur - bDur : null,
      latencyDeltaPct: cDur !== null && bDur > 0 ? Number((((cDur - bDur) / bDur) * 100).toFixed(1)) : null,
      headerDiffs,
      bodyDiffs,
    });
  }

  for (const cEv of candReqs) {
    if (consumed.has(cEv.seq)) continue;
    pairs.push({
      key: normalizeEndpointKey(cEv),
      method: cEv.data?.method || 'GET',
      url: cEv.data?.url || '/',
      candidateUrl: cEv.data?.url || '/',
      outcome: 'added',
      baseline: null,
      candidate: {
        status: Number(cEv.data?.status || 0),
        durationMs: Math.round(Number(cEv.data?.durationMs || 0)),
        responseBody: cEv.data?.responseBody ?? null,
        responseHeaders: cEv.data?.responseHeaders || {},
      },
      latencyDeltaMs: null,
      latencyDeltaPct: null,
      headerDiffs: [],
      bodyDiffs: [],
    });
  }

  const baseDurs = baseReqs.map((e) => Number(e.data?.durationMs || 0));
  const candDurs = candReqs.map((e) => Number(e.data?.durationMs || 0));

  return {
    generatedAt: new Date().toISOString(),
    baseline: {
      id: baseline?.id || 'baseline',
      title: baseline?.title || 'Baseline Capsule',
      requestCount: baseReqs.length,
      p50Ms: percentile(baseDurs, 50),
      p95Ms: percentile(baseDurs, 95),
    },
    candidate: {
      id: candidate?.id || 'candidate',
      title: candidate?.title || 'Candidate Capsule',
      requestCount: candReqs.length,
      p50Ms: percentile(candDurs, 50),
      p95Ms: percentile(candDurs, 95),
    },
    summary: {
      totalPairs: pairs.length,
      matched: pairs.filter((p) => p.baseline && p.candidate).length,
      added: pairs.filter((p) => p.outcome === 'added').length,
      removed: pairs.filter((p) => p.outcome === 'removed').length,
      statusRegressions: pairs.filter((p) => p.outcome === 'status-regression').length,
      statusFixes: pairs.filter((p) => p.outcome === 'status-fixed').length,
      latencyRegressions: pairs.filter((p) => p.outcome === 'latency-regression').length,
      payloadChanged: pairs.filter((p) => p.outcome === 'payload-changed').length,
      p50DeltaMs: percentile(candDurs, 50) - percentile(baseDurs, 50),
      p95DeltaMs: percentile(candDurs, 95) - percentile(baseDurs, 95),
    },
    pairs,
  };
}

/**
 * Render a self-contained, zero-CDN Warp-styled side-by-side HTTP replay diff HTML report.
 * @param {object} diffResult Output of `diffCapsulesHttp`.
 */
export function renderReplayDiffHtml(diffResult) {
  const s = diffResult.summary;
  const maxDur = Math.max(
    50,
    ...diffResult.pairs.flatMap((p) => [p.baseline?.durationMs || 0, p.candidate?.durationMs || 0]),
  );

  const svgRows = diffResult.pairs
    .slice(0, 16)
    .map((p, i) => {
      const y = 26 + i * 32;
      const bW = Math.round(((p.baseline?.durationMs || 0) / maxDur) * 320);
      const cW = Math.round(((p.candidate?.durationMs || 0) / maxDur) * 320);
      const label = p.key.length > 36 ? `${p.key.slice(0, 35)}…` : p.key;
      const cColor = p.outcome === 'status-regression' || p.outcome === 'latency-regression'
        ? '#d97a6c'
        : p.outcome === 'status-fixed' || p.outcome === 'latency-improved'
          ? '#8fb38f'
          : '#d4a96a';
      return `<g>
        <text x="8" y="${y + 12}" fill="#dad2c1" font-family="monospace" font-size="10.5">${escapeHtml(label)}</text>
        <rect x="290" y="${y + 1}" width="${Math.max(2, bW)}" height="8" rx="1" fill="#aea69c" />
        <rect x="290" y="${y + 11}" width="${Math.max(2, cW)}" height="8" rx="1" fill="${cColor}" />
        <text x="620" y="${y + 13}" fill="#aea69c" font-family="monospace" font-size="10">${p.baseline?.durationMs ?? '-'}ms → ${p.candidate?.durationMs ?? '-'}ms</text>
      </g>`;
    })
    .join('');

  const svgHeight = 36 + Math.min(16, diffResult.pairs.length) * 32;

  const cardsHtml = diffResult.pairs
    .map((p) => {
      const deltaLabel = p.latencyDeltaMs === null
        ? '—'
        : `${p.latencyDeltaMs >= 0 ? '+' : ''}${p.latencyDeltaMs}ms`;
      const isReg = p.outcome === 'status-regression' || p.outcome === 'latency-regression';
      const isFix = p.outcome === 'status-fixed' || p.outcome === 'latency-improved';
      const badgeCls = isReg ? 'pill-err' : isFix ? 'pill-ok' : 'pill-warn';
      const leftJson = p.baseline ? JSON.stringify(p.baseline.responseBody, null, 2) : '(not present in baseline)';
      const rightJson = p.candidate ? JSON.stringify(p.candidate.responseBody, null, 2) : '(not present in candidate)';
      const diffCount = p.headerDiffs.length + p.bodyDiffs.length;

      return `<article class="pair-card" data-outcome="${escapeHtml(p.outcome)}">
        <header class="pair-head">
          <div class="pair-title mono">
            <span class="method">${escapeHtml(p.method)}</span>
            <span>${escapeHtml(p.url)}</span>
          </div>
          <div class="pair-badges mono">
            <span class="pill ${badgeCls}">${escapeHtml(p.outcome)}</span>
            <span class="muted">${p.baseline?.status ?? '—'} → ${p.candidate?.status ?? '—'}</span>
            <span class="muted">${deltaLabel}</span>
            ${diffCount > 0 ? `<span class="pill pill-warn">${diffCount} field diff(s)</span>` : ''}
          </div>
        </header>
        <div class="sbs-grid">
          <section class="sbs-col">
            <div class="col-label mono">Baseline · ${escapeHtml(diffResult.baseline.id)} (${p.baseline?.durationMs ?? '—'}ms)</div>
            <pre class="mono">${escapeHtml(leftJson)}</pre>
          </section>
          <section class="sbs-col">
            <div class="col-label mono">Candidate · ${escapeHtml(diffResult.candidate.id)} (${p.candidate?.durationMs ?? '—'}ms)</div>
            <pre class="mono">${escapeHtml(rightJson)}</pre>
          </section>
        </div>
      </article>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
  <title>repro-capsule HTTP Replay Diff</title>
  <style>
    :root { --canvas:#2b2622; --deep:#25211d; --soft:#383330; --line:#3f3a36; --ink:#f7f5f0; --body:#c9c0ad; --mute:#aea69c; --ok:#8fb38f; --warn:#d4a96a; --err:#d97a6c; }
    * { box-sizing: border-box; }
    body { margin:0; background:var(--canvas); color:var(--ink); font-family:system-ui,-apple-system,"Segoe UI",sans-serif; font-size:13.5px; line-height:1.45; }
    .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
    .wrap { max-width:1360px; margin:0 auto; padding:22px 24px 40px; }
    header.top { display:flex; justify-content:space-between; align-items:baseline; gap:16px; border-bottom:1px solid var(--line); padding-bottom:12px; margin-bottom:16px; }
    h1 { margin:0; font-size:21px; font-weight:500; letter-spacing:-0.02em; }
    h2 { margin:18px 0 8px; font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--mute); }
    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); border:1px solid var(--line); border-radius:4px; background:var(--deep); overflow:hidden; margin-bottom:14px; }
    .kpi { padding:10px 12px; border-right:1px solid var(--line); }
    .kpi:last-child { border-right:none; }
    .kpi-k { font-size:10.5px; text-transform:uppercase; color:var(--mute); letter-spacing:0.04em; }
    .kpi-v { font-size:17px; margin-top:2px; font-family:ui-monospace,monospace; }
    .ok { color:var(--ok); } .err { color:var(--err); } .warn { color:var(--warn); } .muted { color:var(--mute); font-size:11.5px; }
    .chart { background:var(--deep); border:1px solid var(--line); border-radius:4px; padding:10px 12px; }
    .filters { display:flex; gap:6px; flex-wrap:wrap; margin:14px 0; }
    .chip { background:transparent; color:var(--body); border:1px solid var(--line); border-radius:3px; padding:4px 10px; font-family:ui-monospace,monospace; font-size:11.5px; cursor:pointer; }
    .chip.active { background:var(--soft); color:var(--ink); border-color:var(--ink); }
    .pair-card { background:var(--deep); border:1px solid var(--line); border-radius:4px; margin-bottom:10px; overflow:hidden; }
    .pair-head { display:flex; justify-content:space-between; align-items:center; gap:10px; padding:9px 12px; background:var(--soft); border-bottom:1px solid var(--line); flex-wrap:wrap; }
    .pair-title { display:flex; align-items:center; gap:8px; font-size:12.5px; }
    .method { padding:1px 6px; border:1px solid var(--line); background:var(--deep); border-radius:2px; font-size:10.5px; }
    .pair-badges { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
    .pill { padding:2px 7px; border-radius:9999px; font-size:10.5px; border:1px solid var(--line); }
    .pill-ok { color:var(--ok); border-color:rgba(143,179,143,0.4); }
    .pill-err { color:var(--err); border-color:rgba(217,122,108,0.4); }
    .pill-warn { color:var(--warn); border-color:rgba(212,169,106,0.4); }
    .sbs-grid { display:grid; grid-template-columns:1fr 1fr; }
    .sbs-col { padding:10px 12px; border-right:1px solid var(--line); min-width:0; }
    .sbs-col:last-child { border-right:none; }
    .col-label { font-size:10.5px; color:var(--mute); margin-bottom:6px; }
    pre { margin:0; font-size:11.5px; color:var(--body); background:#231f1c; border:1px solid var(--line); border-radius:3px; padding:8px; max-height:200px; overflow:auto; white-space:pre-wrap; word-break:break-word; }
    @media (max-width:900px) { .sbs-grid { grid-template-columns:1fr; } .sbs-col { border-right:none; border-bottom:1px solid var(--line); } }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="top">
      <h1>repro-capsule · HTTP Replay Diff</h1>
      <div class="mono muted">${escapeHtml(diffResult.baseline.id)} vs ${escapeHtml(diffResult.candidate.id)}</div>
    </header>
    <div class="kpis">
      <div class="kpi"><div class="kpi-k">Total Pairs</div><div class="kpi-v">${s.totalPairs}</div></div>
      <div class="kpi"><div class="kpi-k">Status Regressions</div><div class="kpi-v ${s.statusRegressions > 0 ? 'err' : 'ok'}">${s.statusRegressions}</div></div>
      <div class="kpi"><div class="kpi-k">Status Fixes</div><div class="kpi-v ${s.statusFixes > 0 ? 'ok' : ''}">${s.statusFixes}</div></div>
      <div class="kpi"><div class="kpi-k">Latency Regressions</div><div class="kpi-v ${s.latencyRegressions > 0 ? 'warn' : 'ok'}">${s.latencyRegressions}</div></div>
      <div class="kpi"><div class="kpi-k">P50 Delta</div><div class="kpi-v">${s.p50DeltaMs >= 0 ? '+' : ''}${s.p50DeltaMs}ms</div></div>
      <div class="kpi"><div class="kpi-k">P95 Delta</div><div class="kpi-v">${s.p95DeltaMs >= 0 ? '+' : ''}${s.p95DeltaMs}ms</div></div>
    </div>
    <h2>Latency Comparison (Gray: Baseline · Colored: Candidate)</h2>
    <div class="chart">
      <svg viewBox="0 0 740 ${Math.max(56, svgHeight)}" width="100%" height="${Math.max(56, svgHeight)}" role="img" aria-label="HTTP latency comparison">
        <text x="290" y="14" fill="#aea69c" font-family="monospace" font-size="10">0ms</text>
        <text x="610" y="14" text-anchor="end" fill="#aea69c" font-family="monospace" font-size="10">${maxDur}ms</text>
        ${svgRows}
      </svg>
    </div>
    <div class="filters" id="filters">
      <button class="chip active" data-filter="all" type="button">All (${s.totalPairs})</button>
      <button class="chip" data-filter="regressions" type="button">Regressions (${s.statusRegressions + s.latencyRegressions})</button>
      <button class="chip" data-filter="fixes" type="button">Fixes (${s.statusFixes})</button>
      <button class="chip" data-filter="changed" type="button">Payload/Added/Removed</button>
    </div>
    <div id="cards">${cardsHtml}</div>
  </div>
  <script>
    (() => {
      const chips = document.querySelectorAll('#filters .chip');
      const cards = document.querySelectorAll('.pair-card');
      chips.forEach((btn) => {
        btn.addEventListener('click', () => {
          const f = btn.dataset.filter;
          chips.forEach((c) => c.classList.toggle('active', c === btn));
          cards.forEach((card) => {
            const o = card.dataset.outcome || '';
            let show = true;
            if (f === 'regressions') show = o === 'status-regression' || o === 'latency-regression';
            else if (f === 'fixes') show = o === 'status-fixed' || o === 'latency-improved';
            else if (f === 'changed') show = o === 'payload-changed' || o === 'added' || o === 'removed' || o === 'status-changed';
            card.style.display = show ? '' : 'none';
          });
        });
      });
    })();
  </script>
</body>
</html>
`;
}
