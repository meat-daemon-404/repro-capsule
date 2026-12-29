(() => {
  'use strict';

  const state = {
    capsules: [],
    activeId: null,
    capsule: null,
    frames: [],
    activeFrameIdx: -1,
    playTimer: null,
    selectedSeq: null,
    showIntegrityPanel: false,
    activeTab: 'timeline',
    typeFilter: 'all',
    severityFilter: 'all',
    searchQuery: '',
    ticketFormat: 'markdown',
    ticketCache: new Map(),
    mcpTools: [],
  };

  const $ = (id) => document.getElementById(id);

  const el = {
    capsuleSelect: $('capsuleSelect'),
    importBtn: $('importBtn'),
    importFileInput: $('importFileInput'),
    integrityPill: $('integrityPill'),
    redactionPill: $('redactionPill'),
    verifyBtn: $('verifyBtn'),
    exportJsonBtn: $('exportJsonBtn'),
    copyTicketBtn: $('copyTicketBtn'),
    incidentTitle: $('incidentTitle'),
    incidentDesc: $('incidentDesc'),
    incidentMeta: $('incidentMeta'),
    kpiStrip: $('kpiStrip'),
    filmstripGrid: $('filmstripGrid'),
    frameCursorLabel: $('frameCursorLabel'),
    prevFrameBtn: $('prevFrameBtn'),
    playFramesBtn: $('playFramesBtn'),
    nextFrameBtn: $('nextFrameBtn'),
    filterToolbar: $('filterToolbar'),
    searchInput: $('searchInput'),
    typeFilters: $('typeFilters'),
    severitySelect: $('severitySelect'),
    timelineCount: $('timelineCount'),
    timelineList: $('timelineList'),
    waterfallMeta: $('waterfallMeta'),
    waterfallWrap: $('waterfallWrap'),
    gitMeta: $('gitMeta'),
    gitDiffWrap: $('gitDiffWrap'),
    ticketFormatGroup: $('ticketFormatGroup'),
    copyCurrentFormatBtn: $('copyCurrentFormatBtn'),
    downloadFormatBtn: $('downloadFormatBtn'),
    ticketPreview: $('ticketPreview'),
    mcpWrap: $('mcpWrap'),
    toggleIntegrityBtn: $('toggleIntegrityBtn'),
    inspectorBody: $('inspectorBody'),
    footerDigest: $('footerDigest'),
    toast: $('toast'),
  };

  let toastTimer = null;
  function showToast(msg, tone = 'info') {
    el.toast.textContent = msg;
    el.toast.className = `toast mono${tone === 'ok' ? ' is-ok' : tone === 'err' ? ' is-err' : ''}`;
    el.toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      el.toast.hidden = true;
    }, 2800);
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function fmtOffset(ms) {
    const clamped = Math.max(0, Number(ms || 0));
    return `T+${(clamped / 1000).toFixed(2)}s`;
  }

  function fmtDuration(ms) {
    const n = Number(ms || 0);
    if (n >= 1000) return `${(n / 1000).toFixed(2)}s`;
    return `${Math.round(n)}ms`;
  }

  function severityRank(sev) {
    return { debug: 0, info: 1, warn: 2, error: 3, fatal: 4 }[sev] ?? 1;
  }

  function hasRedactedMarker(ev) {
    try {
      return JSON.stringify(ev).includes('[REDACTED:');
    } catch {
      return false;
    }
  }

  function getFilteredEvents() {
    if (!state.capsule) return [];
    const q = state.searchQuery.trim().toLowerCase();
    return (state.capsule.events || []).filter((ev) => {
      if (state.typeFilter !== 'all' && ev.type !== state.typeFilter) return false;
      if (state.severityFilter === 'error') {
        if (ev.severity !== 'error' && ev.severity !== 'fatal') return false;
      } else if (state.severityFilter === 'warn') {
        if (severityRank(ev.severity) < 2) return false;
      } else if (state.severityFilter === 'info') {
        if (severityRank(ev.severity) < 1) return false;
      } else if (state.severityFilter === 'debug') {
        if (ev.severity !== 'debug') return false;
      }
      if (q) {
        const hay = `${ev.type} ${ev.severity} ${ev.summary} ${JSON.stringify(ev.data || {})}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  async function apiFetch(url, options) {
    const res = await fetch(url, options);
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const err = await res.json();
        if (err.error) msg = err.error;
      } catch {
        // Keep status message.
      }
      throw new Error(msg);
    }
    return res;
  }

  async function copyText(text, label = 'Copied to clipboard') {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label, 'ok');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(label, 'ok');
    }
  }

  function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ── Data Loading ───────────────────────────────────────────────────────────

  async function bootstrap() {
    try {
      const [capRes, mcpRes] = await Promise.all([
        apiFetch('/api/capsules').then((r) => r.json()),
        apiFetch('/api/mcp/tools').then((r) => r.json()),
      ]);
      state.capsules = capRes.capsules || [];
      state.mcpTools = mcpRes.tools || [];
      renderCapsuleSelect();
      renderMcpTools();

      if (state.capsules.length > 0) {
        await loadCapsule(state.capsules[0].id);
      }
    } catch (err) {
      el.incidentTitle.textContent = 'Failed to load capsules';
      el.incidentDesc.textContent = err.message;
      showToast(err.message, 'err');
    }
  }

  function renderCapsuleSelect() {
    el.capsuleSelect.innerHTML = state.capsules
      .map((c) => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.id)} (${c.eventCount} events)</option>`)
      .join('');
    if (state.activeId) {
      el.capsuleSelect.value = state.activeId;
    }
  }

  async function loadCapsule(id) {
    stopPlayback();
    state.activeId = id;
    state.ticketCache.clear();
    const capsule = await apiFetch(`/api/capsules/${encodeURIComponent(id)}`).then((r) => r.json());
    const verify = await apiFetch(`/api/capsules/${encodeURIComponent(id)}/verify`).then((r) => r.json());
    capsule._verification = verify;
    state.capsule = capsule;
    state.frames = (capsule.events || []).filter((e) => e.type === 'frame');
    state.activeFrameIdx = state.frames.length > 0 ? Math.min(3, state.frames.length - 1) : -1;
    state.showIntegrityPanel = false;

    // Auto-select the primary error or first failed network call for immediate forensic value.
    const primarySeq = capsule.summary?.primaryError?.seq;
    const firstFailedNet = (capsule.events || []).find(
      (e) => e.type === 'network' && Number(e.data?.status || 0) >= 500
    );
    state.selectedSeq = primarySeq || firstFailedNet?.seq || capsule.events?.[0]?.seq || null;

    el.capsuleSelect.value = id;
    renderHeader();
    renderFilmstrip();
    renderTimeline();
    renderWaterfall();
    renderGitDiff();
    renderInspector();
    // Bring the initially selected error row into view inside the timeline scroller only.
    const selRow = el.timelineList.querySelector('.timeline-row.selected');
    if (selRow) {
      el.timelineList.scrollTop = Math.max(0, selRow.offsetTop - el.timelineList.clientHeight / 2);
    }
    if (state.activeTab === 'ticket') {
      await loadTicketPreview(state.ticketFormat);
    }
  }

  // ── Rendering ──────────────────────────────────────────────────────────────

  function renderHeader() {
    const c = state.capsule;
    if (!c) return;
    const v = c._verification || { valid: false };
    const s = c.summary || {};
    const git = c.git || {};
    const shortSha = (c.integrity?.sha256 || '').slice(0, 12);

    el.integrityPill.textContent = v.valid ? `SHA-256 verified · ${shortSha.slice(0, 8)}` : 'SHA-256 MISMATCH';
    el.integrityPill.className = `pill mono ${v.valid ? 'pill-ok' : 'pill-err'}`;

    const rCount = c.redaction?.count || 0;
    el.redactionPill.textContent = `${rCount} redacted`;
    el.redactionPill.className = `pill mono ${rCount > 0 ? 'pill-warn' : 'pill-ok'}`;

    el.incidentTitle.textContent = c.title;
    const firstSentence = c.description ? escapeHtml(c.description) : '';
    el.incidentDesc.innerHTML = firstSentence
      ? `${firstSentence} <span class="serif-em">— immutable forensic snapshot</span>`
      : '<span class="serif-em">Immutable rolling-window snapshot</span>';

    const env = c.environment || {};
    el.incidentMeta.innerHTML =
      `${escapeHtml(env.app || 'app')} · ${escapeHtml(env.route || '/')}<br>` +
      `${escapeHtml(env.viewport || '1440x900')} · ${escapeHtml(env.browser || 'Chromium')}`;

    const dirtyCount = Array.isArray(git.modifiedFiles) ? git.modifiedFiles.length : 0;
    el.kpiStrip.innerHTML = [
      { label: 'Window Span', value: fmtDuration(s.durationMs || 0), cls: '' },
      { label: 'Total Events', value: String(s.eventCount || 0), cls: '' },
      { label: 'Runtime Errors', value: String(s.errorCount || 0), cls: (s.errorCount || 0) > 0 ? 'is-err' : 'is-ok' },
      { label: 'Failed HTTP', value: `${s.failedRequests || 0} / ${s.networkCount || 0}`, cls: (s.failedRequests || 0) > 0 ? 'is-err' : 'is-ok' },
      { label: 'Git State', value: `${git.branch || 'HEAD'} (${dirtyCount} dirty)`, cls: dirtyCount > 0 ? 'is-warn' : '' },
      { label: 'Digest (SHA-256)', value: `${shortSha}...`, cls: v.valid ? 'is-ok' : 'is-err' },
    ]
      .map(
        (k) => `
        <div class="kpi-cell">
          <div class="kpi-label">${escapeHtml(k.label)}</div>
          <div class="kpi-value ${k.cls}" title="${escapeHtml(k.value)}">${escapeHtml(k.value)}</div>
        </div>`
      )
      .join('');

    el.footerDigest.textContent = `${c.format} · sha256:${c.integrity?.sha256 || ''}`;
  }

  function renderFilmstrip() {
    const startTs = state.capsule?.summary?.startTs ?? 0;
    if (state.frames.length === 0) {
      el.filmstripGrid.innerHTML = '<div class="empty-state">No frame thumbnails captured in this capsule.</div>';
      el.frameCursorLabel.textContent = '0 / 0';
      return;
    }

    el.frameCursorLabel.textContent = `${state.activeFrameIdx + 1} / ${state.frames.length}`;
    el.filmstripGrid.innerHTML = state.frames
      .map((fr, idx) => {
        const active = idx === state.activeFrameIdx ? 'active' : '';
        const offset = fmtOffset(fr.ts - startTs);
        return `
          <button class="frame-card ${active}" type="button" data-frame-idx="${idx}" title="${escapeHtml(fr.data?.caption || fr.summary)}">
            <img class="frame-thumb" src="${escapeHtml(fr.data?.dataUrl || '')}" alt="${escapeHtml(fr.summary)}" />
            <div class="frame-meta">
              <span class="frame-label">${escapeHtml(fr.data?.label || fr.summary)}</span>
              <span class="frame-time">${offset}</span>
            </div>
          </button>`;
      })
      .join('');

    el.filmstripGrid.querySelectorAll('.frame-card').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.dataset.frameIdx);
        selectFrame(idx);
      });
    });
  }

  function selectFrame(idx) {
    if (state.frames.length === 0) return;
    state.activeFrameIdx = (idx + state.frames.length) % state.frames.length;
    const frame = state.frames[state.activeFrameIdx];
    state.selectedSeq = frame.seq;
    state.showIntegrityPanel = false;
    renderFilmstrip();
    renderTimeline();
    renderInspector();
  }

  function stopPlayback() {
    if (state.playTimer) {
      clearInterval(state.playTimer);
      state.playTimer = null;
      el.playFramesBtn.textContent = 'Play';
    }
  }

  function togglePlayback() {
    if (state.frames.length <= 1) return;
    if (state.playTimer) {
      stopPlayback();
      return;
    }
    el.playFramesBtn.textContent = 'Pause';
    state.playTimer = setInterval(() => {
      selectFrame(state.activeFrameIdx + 1);
    }, 1100);
  }

  function renderTimeline() {
    if (!state.capsule) return;
    const startTs = state.capsule.summary?.startTs ?? 0;
    const events = getFilteredEvents();
    const total = state.capsule.events?.length || 0;
    const activeFrameTs = state.activeFrameIdx >= 0 ? state.frames[state.activeFrameIdx]?.ts : null;

    el.timelineCount.innerHTML =
      `<span>Showing ${events.length} of ${total} event(s)</span>` +
      `<span>${activeFrameTs ? `Frame focus: ${fmtOffset(activeFrameTs - startTs)} (±1.5s highlighted)` : 'Click any row to inspect'}</span>`;

    if (events.length === 0) {
      el.timelineList.innerHTML = '<div class="empty-state">No events match current filters.</div>';
      return;
    }

    el.timelineList.innerHTML = events
      .map((ev) => {
        const isSel = ev.seq === state.selectedSeq && !state.showIntegrityPanel;
        const isCorr = !isSel && activeFrameTs !== null && Math.abs(ev.ts - activeFrameTs) <= 1500;
        const offset = fmtOffset(ev.ts - startTs);
        let badgeHtml = '';
        if (ev.type === 'network') {
          const st = Number(ev.data?.status || 0);
          const sCls = st >= 500 || ev.data?.failed ? 's-err' : st >= 400 ? 's-warn' : 's-ok';
          badgeHtml += `<span class="status-tag ${sCls}">${st || 'ERR'} · ${Math.round(ev.data?.durationMs || 0)}ms</span>`;
        }
        if (hasRedactedMarker(ev)) {
          badgeHtml += `<span class="redact-tag" title="Contains redacted secret field">scrubbed</span>`;
        }
        return `
          <button
            class="timeline-row ${isSel ? 'selected' : ''} ${isCorr ? 'correlated' : ''}"
            type="button"
            role="option"
            aria-selected="${isSel}"
            data-seq="${ev.seq}"
          >
            <span class="ev-time">${offset}</span>
            <span class="ev-type type-${escapeHtml(ev.type)}">${escapeHtml(ev.type)}</span>
            <span class="sev-dot sev-${escapeHtml(ev.severity)}" title="${escapeHtml(ev.severity)}"></span>
            <span class="ev-summary" title="${escapeHtml(ev.summary)}">${escapeHtml(ev.summary)}</span>
            <span class="ev-badges">${badgeHtml}</span>
          </button>`;
      })
      .join('');

    el.timelineList.querySelectorAll('.timeline-row').forEach((row) => {
      row.addEventListener('click', () => {
        state.selectedSeq = Number(row.dataset.seq);
        state.showIntegrityPanel = false;
        renderTimeline();
        renderInspector();
      });
    });
  }

  function renderWaterfall() {
    if (!state.capsule) return;
    const netEvents = (state.capsule.events || []).filter((e) => e.type === 'network');
    el.waterfallMeta.textContent = `${netEvents.length} HTTP call(s) · click a bar to inspect redacted headers & response payload`;

    if (netEvents.length === 0) {
      el.waterfallWrap.innerHTML = '<div class="empty-state">No network calls recorded in this capsule.</div>';
      return;
    }

    const startTs = Math.min(...netEvents.map((e) => e.ts));
    const endTs = Math.max(...netEvents.map((e) => e.ts + Math.max(20, Number(e.data?.durationMs || 20))));
    const totalSpan = Math.max(500, endTs - startTs);

    const svgW = 860;
    const labelW = 330;
    const barAreaX = labelW + 14;
    const barAreaW = svgW - barAreaX - 96;
    const rowH = 30;
    const topPad = 26;
    const svgH = topPad + netEvents.length * rowH + 10;

    const ticks = [0, 0.25, 0.5, 0.75, 1];
    const ticksXml = ticks
      .map((t) => {
        const x = barAreaX + t * barAreaW;
        const sec = ((t * totalSpan) / 1000).toFixed(1);
        return `
          <line x1="${x.toFixed(1)}" y1="${topPad - 6}" x2="${x.toFixed(1)}" y2="${svgH - 6}" stroke="#3a3531" stroke-width="1" stroke-dasharray="2 3" />
          <text x="${x.toFixed(1)}" y="${topPad - 11}" text-anchor="middle" fill="#aea69c" font-family="monospace" font-size="10">${sec}s</text>
        `;
      })
      .join('');

    const rowsXml = netEvents
      .map((ev, i) => {
        const d = ev.data || {};
        const y = topPad + i * rowH;
        const dur = Math.max(18, Number(d.durationMs || 18));
        const offset = ev.ts - startTs;
        const xStart = barAreaX + (offset / totalSpan) * barAreaW;
        const minVisualW = 22;
        const rawW = (dur / totalSpan) * barAreaW;
        const totalBarW = Math.max(minVisualW, Math.min(barAreaW - (xStart - barAreaX), rawW));

        const status = Number(d.status || 0);
        const mainColor = status >= 500 || d.failed ? '#d97a6c' : status >= 400 ? '#d4a96a' : '#8fb38f';
        const timings = d.timings || { dns: 0, connect: 0, wait: dur * 0.85, receive: dur * 0.15 };
        const tSum = Math.max(1, (timings.dns || 0) + (timings.connect || 0) + (timings.wait || 0) + (timings.receive || 0));

        const connFrac = ((timings.dns || 0) + (timings.connect || 0)) / tSum;
        const waitFrac = (timings.wait || 0) / tSum;
        const connW = totalBarW * connFrac;
        const waitW = totalBarW * waitFrac;
        const recvW = Math.max(2, totalBarW - connW - waitW);

        const shortUrl = (d.url || '/').length > 36 ? `${(d.url || '/').slice(0, 35)}…` : (d.url || '/');
        const selBg = ev.seq === state.selectedSeq ? '#383330' : 'transparent';

        return `
          <g class="wf-row-group" data-seq="${ev.seq}">
            <rect class="wf-row-bg" x="0" y="${y}" width="${svgW}" height="${rowH - 2}" rx="2" fill="${selBg}" />
            <line x1="0" y1="${y + rowH - 2}" x2="${svgW}" y2="${y + rowH - 2}" stroke="#35302c" stroke-width="1" />
            <rect x="6" y="${y + 6}" width="42" height="16" rx="2" fill="#25211d" stroke="#3f3a36" />
            <text x="27" y="${y + 17}" text-anchor="middle" fill="#dad2c1" font-family="monospace" font-size="9.5">${escapeHtml(d.method || 'GET')}</text>
            <text x="56" y="${y + 17}" fill="#f7f5f0" font-family="monospace" font-size="11">${escapeHtml(shortUrl)}</text>
            <rect x="${xStart.toFixed(1)}" y="${y + 7}" width="${connW.toFixed(1)}" height="14" rx="1" fill="#aea69c" />
            <rect x="${(xStart + connW).toFixed(1)}" y="${y + 7}" width="${waitW.toFixed(1)}" height="14" rx="1" fill="${mainColor}" />
            <rect x="${(xStart + connW + waitW).toFixed(1)}" y="${y + 7}" width="${recvW.toFixed(1)}" height="14" rx="1" fill="#dad2c1" opacity="0.7" />
            <text x="${svgW - 8}" y="${y + 17}" text-anchor="end" fill="${mainColor}" font-family="monospace" font-size="11">${status} · ${Math.round(dur)}ms</text>
          </g>
        `;
      })
      .join('');

    el.waterfallWrap.innerHTML = `
      <div class="wf-legend">
        <span><i class="wf-swatch" style="background:#aea69c"></i>DNS / Connect</span>
        <span><i class="wf-swatch" style="background:#8fb38f"></i>2xx Wait</span>
        <span><i class="wf-swatch" style="background:#d4a96a"></i>4xx Conflict</span>
        <span><i class="wf-swatch" style="background:#d97a6c"></i>5xx Failure</span>
        <span><i class="wf-swatch" style="background:#dad2c1;opacity:0.7"></i>Receive</span>
      </div>
      <svg class="waterfall-svg" viewBox="0 0 ${svgW} ${svgH}" role="img" aria-label="Network request timing waterfall">
        ${ticksXml}
        ${rowsXml}
      </svg>
    `;

    el.waterfallWrap.querySelectorAll('.wf-row-group').forEach((g) => {
      g.addEventListener('click', () => {
        state.selectedSeq = Number(g.dataset.seq);
        state.showIntegrityPanel = false;
        renderWaterfall();
        renderTimeline();
        renderInspector();
      });
    });
  }

  function renderGitDiff() {
    if (!state.capsule) return;
    const git = state.capsule.git || {};
    const files = Array.isArray(git.modifiedFiles) ? git.modifiedFiles : [];
    el.gitMeta.innerHTML =
      `<span>branch <strong>${escapeHtml(git.branch || 'unknown')}</strong> @ ${escapeHtml((git.commit || '').slice(0, 7) || 'HEAD')}</span>` +
      `<span>${files.length} dirty file(s) · ${escapeHtml(git.diffSummary || '')}</span>`;

    if (!git.diff) {
      el.gitDiffWrap.innerHTML = '<div class="empty-state">Working tree clean — no diff captured.</div>';
      return;
    }

    const lines = git.diff.split('\n');
    let ln = 0;
    el.gitDiffWrap.innerHTML = lines
      .map((line) => {
        let cls = '';
        let displayLn = '';
        if (line.startsWith('diff --git')) {
          cls = 'diff-file';
        } else if (line.startsWith('@@')) {
          cls = 'diff-hunk';
          const m = line.match(/\+(\d+)/);
          if (m) ln = Number(m[1]) - 1;
        } else if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('index ')) {
          cls = 'diff-hunk';
        } else if (line.startsWith('+')) {
          cls = 'diff-add';
          ln += 1;
          displayLn = String(ln);
        } else if (line.startsWith('-')) {
          cls = 'diff-del';
        } else {
          ln += 1;
          displayLn = String(ln);
        }
        return `<div class="diff-line ${cls}"><span class="diff-ln">${displayLn}</span><span>${escapeHtml(line)}</span></div>`;
      })
      .join('');
  }

  async function loadTicketPreview(format) {
    if (!state.activeId) return;
    state.ticketFormat = format;
    el.ticketFormatGroup.querySelectorAll('.chip').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.format === format);
    });

    if (state.ticketCache.has(format)) {
      el.ticketPreview.textContent = state.ticketCache.get(format);
      return;
    }

    el.ticketPreview.textContent = 'Generating reproduction artifact...';
    try {
      const text = await apiFetch(
        `/api/capsules/${encodeURIComponent(state.activeId)}/ticket?format=${encodeURIComponent(format)}`
      ).then((r) => r.text());
      state.ticketCache.set(format, text);
      el.ticketPreview.textContent = text;
    } catch (err) {
      el.ticketPreview.textContent = `Error: ${err.message}`;
    }
  }

  function renderMcpTools() {
    if (state.mcpTools.length === 0) {
      el.mcpWrap.innerHTML = '<div class="empty-state">No MCP tools registered.</div>';
      return;
    }

    el.mcpWrap.innerHTML = state.mcpTools
      .map((tool) => {
        const sample = JSON.stringify(
          {
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: {
              name: tool.name,
              arguments:
                tool.name === 'list_capsules'
                  ? {}
                  : tool.name === 'query_capsule_events'
                    ? { capsule_id: state.activeId || 'checkout-500-race', type: 'network', status_min: 400 }
                    : tool.name === 'export_repro_script'
                      ? { capsule_id: state.activeId || 'checkout-500-race', format: 'playwright' }
                      : { capsule_id: state.activeId || 'checkout-500-race' },
            },
          },
          null,
          2
        );
        return `
          <div class="mcp-card">
            <div class="mcp-card-head">
              <span class="mcp-name">${escapeHtml(tool.name)}</span>
              <button class="btn btn-mini copy-mcp-btn" type="button" data-sample="${escapeHtml(sample)}">Copy JSON-RPC</button>
            </div>
            <p class="mcp-desc">${escapeHtml(tool.description)}</p>
            <pre class="json-box">${escapeHtml(sample)}</pre>
          </div>`;
      })
      .join('');

    el.mcpWrap.querySelectorAll('.copy-mcp-btn').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.sample, 'Copied MCP JSON-RPC call'));
    });
  }

  function renderInspector() {
    if (!state.capsule) {
      el.inspectorBody.innerHTML = '<div class="empty-state">No capsule loaded.</div>';
      return;
    }

    if (state.showIntegrityPanel) {
      const c = state.capsule;
      const v = c._verification || { valid: false, reason: 'unverified' };
      const rules = Object.entries(c.redaction?.rules || {});
      el.toggleIntegrityBtn.textContent = 'Back to Event';
      el.inspectorBody.innerHTML = `
        <h3 class="insp-title">Integrity &amp; Redaction Audit</h3>
        <div class="${v.valid ? 'pill pill-ok' : 'pill pill-err'} mono" style="width:fit-content">
          ${v.valid ? 'SHA-256 CHECKSUM VALID' : `INVALID: ${escapeHtml(v.reason)}`}
        </div>
        <div class="insp-kv">
          <span class="insp-k">format</span><span class="insp-v">${escapeHtml(c.format)}</span>
          <span class="insp-k">algorithm</span><span class="insp-v">${escapeHtml(c.integrity?.algorithm)}</span>
          <span class="insp-k">sha256</span><span class="insp-v">${escapeHtml(c.integrity?.sha256)}</span>
          <span class="insp-k">bytes</span><span class="insp-v">${escapeHtml(c.integrity?.canonicalBytes)}</span>
          <span class="insp-k">events</span><span class="insp-v">${escapeHtml(c.integrity?.eventCount)}</span>
          <span class="insp-k">scrubbed</span><span class="insp-v">${escapeHtml(c.redaction?.count || 0)} item(s)</span>
        </div>
        <div>
          <div class="insp-block-label">Redacted Secret Rules</div>
          ${rules.length > 0
            ? `<pre class="json-box">${escapeHtml(JSON.stringify(c.redaction.rules, null, 2))}</pre>`
            : '<div class="muted-sm mono">No secrets detected in raw buffer.</div>'}
        </div>
      `;
      return;
    }

    el.toggleIntegrityBtn.textContent = 'Integrity & Redaction';
    const ev = (state.capsule.events || []).find((e) => e.seq === state.selectedSeq);
    if (!ev) {
      el.inspectorBody.innerHTML = '<div class="empty-state">Select any timeline event, frame, or waterfall bar.</div>';
      return;
    }

    const startTs = state.capsule.summary?.startTs ?? 0;
    const scrubbed = hasRedactedMarker(ev);

    // Build payload clone without repeating giant inline SVG data URLs in JSON box.
    const displayData = { ...(ev.data || {}) };
    const framePreviewUrl = ev.type === 'frame' ? displayData.dataUrl : null;
    if (framePreviewUrl) {
      displayData.dataUrl = `[inline svg data URL · ${framePreviewUrl.length} bytes]`;
    }

    const neighbors = (state.capsule.events || [])
      .filter((other) => other.seq !== ev.seq && Math.abs(other.ts - ev.ts) <= 1500)
      .slice(0, 5);

    el.inspectorBody.innerHTML = `
      <h3 class="insp-title">${escapeHtml(ev.summary)}</h3>
      ${scrubbed
        ? '<div class="redaction-notice mono">Sensitive credentials in this event were automatically scrubbed before capsule freeze.</div>'
        : ''}
      <div class="insp-kv">
        <span class="insp-k">sequence</span><span class="insp-v">#${ev.seq}</span>
        <span class="insp-k">type</span><span class="insp-v">${escapeHtml(ev.type)}</span>
        <span class="insp-k">severity</span><span class="insp-v">${escapeHtml(ev.severity)}</span>
        <span class="insp-k">offset</span><span class="insp-v">${fmtOffset(ev.ts - startTs)}</span>
        <span class="insp-k">timestamp</span><span class="insp-v">${escapeHtml(new Date(ev.ts).toISOString())}</span>
      </div>
      ${framePreviewUrl
        ? `<div><div class="insp-block-label">Frame Preview</div><img class="insp-frame-img" src="${escapeHtml(framePreviewUrl)}" alt="${escapeHtml(ev.summary)}" /></div>`
        : ''}
      <div>
        <div class="insp-block-label">Forensic Payload (Redacted JSON)</div>
        <pre class="json-box">${escapeHtml(JSON.stringify(displayData, null, 2))}</pre>
      </div>
      ${neighbors.length > 0
        ? `<div>
            <div class="insp-block-label">Correlated Neighbors (±1.5s)</div>
            <div class="neighbor-list">
              ${neighbors
                .map(
                  (n) => `<button class="neighbor-btn" type="button" data-seq="${n.seq}">
                    <span>${fmtOffset(n.ts - startTs)}</span>
                    <span class="ev-type type-${escapeHtml(n.type)}">${escapeHtml(n.type)}</span>
                    <span class="neighbor-text">${escapeHtml(n.summary)}</span>
                  </button>`
                )
                .join('')}
            </div>
          </div>`
        : ''}
    `;

    el.inspectorBody.querySelectorAll('.neighbor-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedSeq = Number(btn.dataset.seq);
        renderTimeline();
        renderInspector();
      });
    });
  }

  // ── Event Binding ──────────────────────────────────────────────────────────

  el.capsuleSelect.addEventListener('change', async () => {
    try {
      await loadCapsule(el.capsuleSelect.value);
      renderMcpTools();
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  el.importBtn.addEventListener('click', () => el.importFileInput.click());
  el.importFileInput.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      const res = await apiFetch('/api/capsules/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(parsed),
      }).then((r) => r.json());
      const listRes = await apiFetch('/api/capsules').then((r) => r.json());
      state.capsules = listRes.capsules || [];
      renderCapsuleSelect();
      await loadCapsule(res.capsule.id);
      showToast(
        res.verification?.valid
          ? `Imported ${res.capsule.id} (SHA-256 valid)`
          : `Imported ${res.capsule.id} (WARNING: checksum mismatch)`,
        res.verification?.valid ? 'ok' : 'err'
      );
    } catch (err) {
      showToast(`Import failed: ${err.message}`, 'err');
    } finally {
      e.target.value = '';
    }
  });

  el.verifyBtn.addEventListener('click', async () => {
    if (!state.activeId) return;
    try {
      const result = await apiFetch(`/api/capsules/${encodeURIComponent(state.activeId)}/verify`).then((r) => r.json());
      state.capsule._verification = result;
      state.showIntegrityPanel = true;
      renderHeader();
      renderInspector();
      showToast(
        result.valid ? `Verified SHA-256 (${result.eventCount} events)` : `Tamper detected: ${result.reason}`,
        result.valid ? 'ok' : 'err'
      );
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  el.exportJsonBtn.addEventListener('click', () => {
    if (!state.capsule) return;
    const clean = { ...state.capsule };
    delete clean._verification;
    downloadFile(
      `${clean.id}.capsule.json`,
      `${JSON.stringify(clean, null, 2)}\n`,
      'application/json;charset=utf-8'
    );
    showToast(`Exported ${clean.id}.capsule.json`, 'ok');
  });

  el.copyTicketBtn.addEventListener('click', async () => {
    if (!state.activeId) return;
    try {
      const md = await apiFetch(`/api/capsules/${encodeURIComponent(state.activeId)}/ticket?format=markdown`).then((r) => r.text());
      state.ticketCache.set('markdown', md);
      await copyText(md, 'Copied Markdown bug ticket');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  el.prevFrameBtn.addEventListener('click', () => {
    stopPlayback();
    selectFrame(state.activeFrameIdx - 1);
  });

  el.nextFrameBtn.addEventListener('click', () => {
    stopPlayback();
    selectFrame(state.activeFrameIdx + 1);
  });

  el.playFramesBtn.addEventListener('click', togglePlayback);

  el.toggleIntegrityBtn.addEventListener('click', () => {
    state.showIntegrityPanel = !state.showIntegrityPanel;
    renderTimeline();
    renderInspector();
  });

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const tab = btn.dataset.tab;
      state.activeTab = tab;
      document.querySelectorAll('.tab-btn').forEach((b) => {
        const active = b.dataset.tab === tab;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      ['timeline', 'waterfall', 'git', 'ticket', 'mcp'].forEach((name) => {
        const panel = $(`tabBody${name[0].toUpperCase()}${name.slice(1)}`);
        if (panel) panel.classList.toggle('active', name === tab);
      });
      el.filterToolbar.style.display = tab === 'timeline' ? 'flex' : 'none';
      if (tab === 'ticket') {
        await loadTicketPreview(state.ticketFormat);
      }
      if (tab === 'mcp') {
        renderMcpTools();
      }
    });
  });

  el.searchInput.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderTimeline();
  });

  el.typeFilters.querySelectorAll('.chip').forEach((chip) => {
    chip.addEventListener('click', () => {
      state.typeFilter = chip.dataset.type;
      el.typeFilters.querySelectorAll('.chip').forEach((c) => c.classList.toggle('active', c === chip));
      renderTimeline();
    });
  });

  el.severitySelect.addEventListener('change', (e) => {
    state.severityFilter = e.target.value;
    renderTimeline();
  });

  el.ticketFormatGroup.querySelectorAll('.chip').forEach((btn) => {
    btn.addEventListener('click', () => loadTicketPreview(btn.dataset.format));
  });

  el.copyCurrentFormatBtn.addEventListener('click', () => {
    copyText(el.ticketPreview.textContent || '', `Copied ${state.ticketFormat} repro`);
  });

  el.downloadFormatBtn.addEventListener('click', () => {
    if (!state.activeId) return;
    const ext = state.ticketFormat === 'playwright' ? 'spec.mjs' : state.ticketFormat === 'curl' ? 'sh' : 'md';
    downloadFile(`${state.activeId}.${ext}`, el.ticketPreview.textContent || '');
    showToast(`Downloaded ${state.activeId}.${ext}`, 'ok');
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement !== el.searchInput && state.activeTab === 'timeline') {
      e.preventDefault();
      el.searchInput.focus();
    } else if (e.key === 'Escape' && document.activeElement === el.searchInput) {
      el.searchInput.value = '';
      state.searchQuery = '';
      el.searchInput.blur();
      renderTimeline();
    }
  });

  bootstrap();
})();
