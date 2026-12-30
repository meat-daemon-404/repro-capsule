/**
 * Time-windowed multimodal ring buffer for developer bug forensics.
 * Stores console logs, HTTP/CDP network calls, DOM actions, runtime errors,
 * git dirty snapshots, and lightweight frame thumbnails inside strict
 * age, count, frame, and memory caps.
 */

export const EVENT_TYPES = Object.freeze([
  'console',
  'network',
  'dom',
  'error',
  'git',
  'frame',
  'note',
]);

export const SEVERITIES = Object.freeze([
  'debug',
  'info',
  'warn',
  'error',
  'fatal',
]);

const VALID_TYPES = new Set(EVENT_TYPES);
const VALID_SEVERITIES = new Set(SEVERITIES);

function estimateBytes(value) {
  try {
    return Buffer.byteLength(JSON.stringify(value), 'utf8');
  } catch {
    return 256;
  }
}

function cloneValue(value, seen = new WeakSet()) {
  if (typeof structuredClone === 'function') {
    try {
      return structuredClone(value);
    } catch {
      // Fall through to safe recursive clone for functions/symbols/mixed objects.
    }
  }
  if (value === null || value === undefined) return value;
  const t = typeof value;
  if (t === 'string' || t === 'number' || t === 'boolean') return value;
  if (t === 'bigint') return value.toString();
  if (t === 'function' || t === 'symbol') return `[${t}]`;
  if (value instanceof Date) return value.toISOString();
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => cloneValue(item, seen));
    }
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = cloneValue(v, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

function normalizeSeverity(type, severity) {
  if (severity && VALID_SEVERITIES.has(severity)) {
    return severity;
  }
  if (type === 'error') return 'error';
  if (type === 'git' || type === 'frame') return 'debug';
  return 'info';
}

function normalizeError(err) {
  if (err instanceof Error) {
    return {
      name: err.name || 'Error',
      message: err.message || String(err),
      stack: err.stack || '',
    };
  }
  if (typeof err === 'object' && err !== null) {
    return {
      name: err.name || 'Error',
      message: err.message || String(err),
      stack: err.stack || '',
    };
  }
  return {
    name: 'Error',
    message: String(err),
    stack: '',
  };
}

export class RingBuffer {
  /**
   * @param {object} [options]
   * @param {number} [options.windowMs=60000] Rolling retention window in ms.
   * @param {number} [options.maxEvents=2000] Maximum retained events.
   * @param {number} [options.maxBytes=8388608] Maximum retained UTF-8 bytes.
   * @param {number} [options.maxFrames=60] Maximum retained frame thumbnails.
   * @param {() => number} [options.clock] Timestamp supplier returning epoch ms.
   */
  constructor(options = {}) {
    const {
      windowMs = 60_000,
      maxEvents = 2_000,
      maxBytes = 8 * 1024 * 1024,
      maxFrames = 60,
      clock = () => Date.now(),
    } = options;

    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new RangeError('windowMs must be a positive finite number');
    }
    if (!Number.isInteger(maxEvents) || maxEvents <= 0) {
      throw new RangeError('maxEvents must be a positive integer');
    }
    if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
      throw new RangeError('maxBytes must be a positive finite number');
    }
    if (!Number.isInteger(maxFrames) || maxFrames < 0) {
      throw new RangeError('maxFrames must be a non-negative integer');
    }

    this.windowMs = windowMs;
    this.maxEvents = maxEvents;
    this.maxBytes = maxBytes;
    this.maxFrames = maxFrames;
    this.clock = clock;

    this._entries = [];
    this._bytes = 0;
    this._frameCount = 0;
    this._nextSeq = 1;
    this._maxTs = -Infinity;

    this._totalPushed = 0;
    this._evictedByAge = 0;
    this._evictedByCount = 0;
    this._evictedByBytes = 0;
    this._evictedByFrames = 0;
  }

  /**
   * Append an event into the rolling window and enforce retention caps.
   * @param {object} event
   * @returns {object|null} Stored event clone, or null if immediately dropped.
   */
  push(event) {
    if (!event || typeof event !== 'object') {
      throw new TypeError('event must be a non-null object');
    }

    const type = VALID_TYPES.has(event.type) ? event.type : 'note';
    const rawTs = event.ts !== undefined ? Number(event.ts) : Number(this.clock());
    const ts = Number.isFinite(rawTs) ? rawTs : Number(this.clock());
    const severity = normalizeSeverity(type, event.severity);
    const summary = typeof event.summary === 'string' && event.summary.trim()
      ? event.summary.trim()
      : `${type} event`;

    const normalized = {
      seq: this._nextSeq++,
      ts,
      type,
      severity,
      summary,
      data: event.data !== undefined ? cloneValue(event.data) : {},
    };

    if (event.tags && Array.isArray(event.tags) && event.tags.length > 0) {
      normalized.tags = event.tags.map(String);
    }

    const bytes = estimateBytes(normalized);
    this._totalPushed += 1;

    // Single event exceeding maxBytes is dropped instead of emptying the buffer.
    if (bytes > this.maxBytes) {
      this._evictedByBytes += 1;
      return null;
    }

    // Disallow frame events if maxFrames is 0.
    if (type === 'frame' && this.maxFrames === 0) {
      this._evictedByFrames += 1;
      return null;
    }

    const watermark = Math.max(this._maxTs, Number(this.clock()), ts);
    const cutoff = watermark - this.windowMs;
    if (ts < cutoff) {
      this._evictedByAge += 1;
      return null;
    }

    // Insert keeping chronological order (fast path: append at end).
    const entry = { event: normalized, bytes };
    if (this._entries.length === 0 || ts >= this._entries[this._entries.length - 1].event.ts) {
      this._entries.push(entry);
    } else {
      let idx = this._entries.length;
      while (idx > 0 && this._entries[idx - 1].event.ts > ts) {
        idx -= 1;
      }
      this._entries.splice(idx, 0, entry);
    }

    this._bytes += bytes;
    if (type === 'frame') this._frameCount += 1;
    if (ts > this._maxTs) this._maxTs = ts;

    this.evict(watermark);
    return cloneValue(normalized);
  }

  /**
   * Enforce time window, frame cap, event count cap, and byte budget.
   * @param {number} [referenceTs]
   * @returns {number} Number of evicted events in this pass.
   */
  evict(referenceTs) {
    let evicted = 0;
    const now = Number(this.clock());
    const watermark = referenceTs !== undefined
      ? Math.max(Number(referenceTs), this._maxTs)
      : Math.max(now, this._maxTs);

    if (!Number.isFinite(watermark)) {
      return 0;
    }

    const cutoff = watermark - this.windowMs;

    // 1. Age-based eviction (entries are sorted ascending by ts).
    while (this._entries.length > 0 && this._entries[0].event.ts < cutoff) {
      const removed = this._entries.shift();
      this._bytes -= removed.bytes;
      if (removed.event.type === 'frame') this._frameCount -= 1;
      this._evictedByAge += 1;
      evicted += 1;
    }

    // 2. Frame count cap (evict oldest frames while keeping logs/network intact).
    if (this._frameCount > this.maxFrames) {
      for (let i = 0; i < this._entries.length && this._frameCount > this.maxFrames; ) {
        if (this._entries[i].event.type === 'frame') {
          const [removed] = this._entries.splice(i, 1);
          this._bytes -= removed.bytes;
          this._frameCount -= 1;
          this._evictedByFrames += 1;
          evicted += 1;
        } else {
          i += 1;
        }
      }
    }

    // 3. Total event count cap (FIFO).
    while (this._entries.length > this.maxEvents) {
      const removed = this._entries.shift();
      this._bytes -= removed.bytes;
      if (removed.event.type === 'frame') this._frameCount -= 1;
      this._evictedByCount += 1;
      evicted += 1;
    }

    // 4. Memory byte budget cap (FIFO).
    while (this._entries.length > 0 && this._bytes > this.maxBytes) {
      const removed = this._entries.shift();
      this._bytes -= removed.bytes;
      if (removed.event.type === 'frame') this._frameCount -= 1;
      this._evictedByBytes += 1;
      evicted += 1;
    }

    if (this._bytes < 0) this._bytes = 0;
    if (this._frameCount < 0) this._frameCount = 0;
    return evicted;
  }

  /**
   * Return retained events inside the active rolling window.
   * @param {object} [filter]
   * @param {string[]} [filter.types]
   * @param {string[]} [filter.severities]
   * @param {number} [filter.minTs]
   * @param {number} [filter.maxTs]
   * @param {boolean} [filter.clone=true]
   * @returns {object[]}
   */
  snapshot(filter = {}) {
    this.evict();
    const typeSet = filter.types ? new Set(filter.types) : null;
    const sevSet = filter.severities ? new Set(filter.severities) : null;
    const minTs = filter.minTs !== undefined ? Number(filter.minTs) : -Infinity;
    const maxTs = filter.maxTs !== undefined ? Number(filter.maxTs) : Infinity;
    const shouldClone = filter.clone !== false;

    const result = [];
    for (const entry of this._entries) {
      const ev = entry.event;
      if (typeSet && !typeSet.has(ev.type)) continue;
      if (sevSet && !sevSet.has(ev.severity)) continue;
      if (ev.ts < minTs || ev.ts > maxTs) continue;
      result.push(shouldClone ? cloneValue(ev) : ev);
    }
    return result;
  }

  /**
   * Return ring buffer utilization and eviction counters.
   */
  stats() {
    this.evict();
    const countsByType = {};
    const countsBySeverity = {};
    for (const t of EVENT_TYPES) countsByType[t] = 0;
    for (const s of SEVERITIES) countsBySeverity[s] = 0;

    for (const { event } of this._entries) {
      countsByType[event.type] = (countsByType[event.type] || 0) + 1;
      countsBySeverity[event.severity] = (countsBySeverity[event.severity] || 0) + 1;
    }

    const oldestTs = this._entries.length > 0 ? this._entries[0].event.ts : null;
    const newestTs = this._entries.length > 0 ? this._entries[this._entries.length - 1].event.ts : null;

    return {
      count: this._entries.length,
      bytes: this._bytes,
      frameCount: this._frameCount,
      windowMs: this.windowMs,
      maxEvents: this.maxEvents,
      maxBytes: this.maxBytes,
      maxFrames: this.maxFrames,
      oldestTs,
      newestTs,
      spanMs: oldestTs !== null && newestTs !== null ? newestTs - oldestTs : 0,
      totalPushed: this._totalPushed,
      evictedByAge: this._evictedByAge,
      evictedByCount: this._evictedByCount,
      evictedByBytes: this._evictedByBytes,
      evictedByFrames: this._evictedByFrames,
      countsByType,
      countsBySeverity,
    };
  }

  clear() {
    this._entries = [];
    this._bytes = 0;
    this._frameCount = 0;
    this._maxTs = -Infinity;
  }

  // ── Multimodal convenience helpers ─────────────────────────────────────────

  log(level, message, data = {}, ts) {
    const severity = VALID_SEVERITIES.has(level) ? level : 'info';
    return this.push({
      type: 'console',
      severity,
      summary: message,
      ts,
      data: { level: severity, message, ...data },
    });
  }

  network(entry, ts) {
    const status = Number(entry.status || 0);
    const severity = status >= 500 || entry.failed
      ? 'error'
      : status >= 400
        ? 'warn'
        : 'info';
    const method = (entry.method || 'GET').toUpperCase();
    const url = entry.url || '/';
    const durationMs = Number(entry.durationMs || 0);
    return this.push({
      type: 'network',
      severity,
      summary: `${method} ${url} -> ${status || 'ERR'} (${durationMs}ms)`,
      ts: ts !== undefined ? ts : entry.ts,
      data: {
        method,
        url,
        status,
        statusText: entry.statusText || '',
        durationMs,
        timings: entry.timings || null,
        requestHeaders: entry.requestHeaders || {},
        responseHeaders: entry.responseHeaders || {},
        requestBody: entry.requestBody ?? null,
        responseBody: entry.responseBody ?? null,
        initiator: entry.initiator || '',
        failed: Boolean(entry.failed || status >= 500),
      },
    });
  }

  dom(action, target, data = {}, ts) {
    return this.push({
      type: 'dom',
      severity: 'info',
      summary: `${action} ${target}`,
      ts,
      data: { action, target, ...data },
    });
  }

  error(err, data = {}, ts) {
    const normalized = normalizeError(err);
    const prefix = `${normalized.name}: `;
    const cleanMessage = normalized.message.startsWith(prefix)
      ? normalized.message.slice(prefix.length)
      : normalized.message;
    return this.push({
      type: 'error',
      severity: data.fatal ? 'fatal' : 'error',
      summary: `${normalized.name}: ${cleanMessage}`,
      ts,
      data: { ...normalized, message: cleanMessage, ...data },
    });
  }

  git(snapshot, ts) {
    const branch = snapshot.branch || 'HEAD';
    const modifiedCount = Array.isArray(snapshot.modifiedFiles)
      ? snapshot.modifiedFiles.length
      : 0;
    return this.push({
      type: 'git',
      severity: modifiedCount > 0 ? 'warn' : 'debug',
      summary: `git ${branch}@${(snapshot.commit || '').slice(0, 7) || 'unknown'} (${modifiedCount} dirty)`,
      ts,
      data: snapshot,
    });
  }

  frame(frameData, ts) {
    const label = frameData.label || 'Frame snapshot';
    return this.push({
      type: 'frame',
      severity: 'debug',
      summary: label,
      ts: ts !== undefined ? ts : frameData.ts,
      data: {
        label,
        route: frameData.route || '/',
        viewport: frameData.viewport || '1440x900',
        dataUrl: frameData.dataUrl || '',
        caption: frameData.caption || '',
      },
    });
  }
}
