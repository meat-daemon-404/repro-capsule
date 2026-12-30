/**
 * Deterministic secret redactor for forensic bug capsules.
 * Recursively scrubs Bearer/Basic tokens, JWTs, API keys, cookies,
 * Authorization headers, private key blocks, query secrets, and password
 * fields without mutating caller inputs.
 */

const SENSITIVE_KEY_EXACT = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
  'x-csrf-token',
  'x-stripe-signature',
  'stripe-signature',
  'password',
  'passwd',
  'pwd',
  'passphrase',
  'secret',
  'client_secret',
  'clientsecret',
  'api_key',
  'apikey',
  'access_token',
  'accesstoken',
  'refresh_token',
  'refreshtoken',
  'id_token',
  'idtoken',
  'token',
  'auth_token',
  'session',
  'sessionid',
  'session_id',
  'private_key',
  'privatekey',
  'credit_card',
  'creditcard',
  'card_number',
  'cardnumber',
  'cvv',
  'cvc',
  'ssn',
]);

const STRING_RULES = [
  {
    name: 'private-key',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => '[REDACTED:private-key]',
  },
  {
    name: 'bearer-token',
    regex: /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    replace: (_, scheme) => `${scheme} [REDACTED:bearer-token]`,
  },
  {
    name: 'basic-auth',
    regex: /\b(Basic)\s+[A-Za-z0-9+/=]{8,}/gi,
    replace: (_, scheme) => `${scheme} [REDACTED:basic-auth]`,
  },
  {
    name: 'jwt',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{8,}\b/g,
    replace: () => '[REDACTED:jwt]',
  },
  {
    name: 'api-key-sk',
    regex: /\bsk-(?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{12,}\b/g,
    replace: () => '[REDACTED:api-key]',
  },
  {
    name: 'api-key-stripe',
    regex: /\b(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
    replace: () => '[REDACTED:stripe-key]',
  },
  {
    name: 'github-token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replace: () => '[REDACTED:github-token]',
  },
  {
    name: 'aws-access-key',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replace: () => '[REDACTED:aws-key]',
  },
  {
    name: 'google-api-key',
    regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g,
    replace: () => '[REDACTED:google-api-key]',
  },
  {
    name: 'slack-token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
    replace: () => '[REDACTED:slack-token]',
  },
  {
    name: 'query-secret',
    regex: /([?&](?:api_?key|access_token|refresh_token|id_token|auth_token|token|secret|password|passwd|sig|signature|auth)=)([^&#\s]+)/gi,
    replace: (_, prefix) => `${prefix}[REDACTED:query-secret]`,
  },
  {
    name: 'cookie-pair',
    regex: /\b((?:session|sessionid|sid|jwt|auth|auth_token|access_token|refresh_token|csrftoken|id_token)=)([^;\s"']+)/gi,
    replace: (_, prefix) => `${prefix}[REDACTED:cookie-value]`,
  },
  {
    name: 'inline-password',
    regex: /(["']?(?:password|passwd|pwd|client_secret|api_key|apikey)["']?\s*[:=]\s*)(?:"([^"]+)"|'([^']+)'|([^\s&,;}"']+))/gi,
    replace: (match, prefix, dq, sq) => {
      if (dq !== undefined) return `${prefix}"[REDACTED:secret-field]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED:secret-field]'`;
      return `${prefix}[REDACTED:secret-field]`;
    },
  },
];

function isSensitiveKey(key) {
  const lower = String(key).toLowerCase();
  if (SENSITIVE_KEY_EXACT.has(lower)) return true;
  if (
    lower.endsWith('_password') ||
    lower.endsWith('_secret') ||
    lower.endsWith('_token') ||
    lower.endsWith('_api_key') ||
    lower.endsWith('-api-key') ||
    lower.endsWith('-secret')
  ) {
    return true;
  }
  return false;
}

function redactSensitiveKeyValue(key, rawValue, recordRule) {
  const lower = String(key).toLowerCase();

  // Preserve auth scheme label when header is Authorization: Bearer/Basic ...
  if (typeof rawValue === 'string') {
    if (lower === 'authorization' || lower === 'proxy-authorization') {
      const bearer = rawValue.match(/^\s*(Bearer|Basic)\s+/i);
      recordRule('header-authorization');
      if (bearer) {
        return `${bearer[1]} [REDACTED:authorization]`;
      }
      return '[REDACTED:authorization]';
    }
    if (lower === 'cookie' || lower === 'set-cookie') {
      recordRule('header-cookie');
      return rawValue
        .split(';')
        .map((part) => {
          const eq = part.indexOf('=');
          if (eq === -1) return part.trim() ? '[REDACTED:cookie]' : '';
          return `${part.slice(0, eq).trim()}=[REDACTED:cookie]`;
        })
        .filter(Boolean)
        .join('; ');
    }
    if (lower.includes('password') || lower === 'passwd' || lower === 'pwd') {
      recordRule('field-password');
      return '[REDACTED:password]';
    }
  }

  if (rawValue === null || rawValue === undefined || rawValue === '') {
    return rawValue;
  }

  recordRule(`field:${lower}`);
  return `[REDACTED:${lower}]`;
}

/**
 * Scrub secrets from a string value and record rule counts.
 * @param {string} str
 * @param {(rule: string) => void} [onMatch]
 * @returns {string}
 */
export function redactString(str, onMatch) {
  if (typeof str !== 'string' || str.length === 0) return str;
  let out = str;
  const hasPemMarker = out.includes('PRIVATE KEY');
  for (const rule of STRING_RULES) {
    if (rule.name === 'private-key' && !hasPemMarker) continue;
    rule.regex.lastIndex = 0;
    let count = 0;
    out = out.replace(rule.regex, (...args) => {
      const fullMatch = args[0];
      if (fullMatch.includes('[REDACTED:')) return fullMatch;
      count += 1;
      return rule.replace(...args);
    });
    if (count > 0 && onMatch) {
      for (let i = 0; i < count; i += 1) {
        onMatch(rule.name);
      }
    }
  }
  return out;
}

/**
 * Recursively redact an arbitrary value, returning a clean clone plus stats.
 * @template T
 * @param {T} input
 * @returns {{ value: T, count: number, rules: Record<string, number> }}
 */
export function redactDeep(input) {
  const rules = {};
  let count = 0;

  const recordRule = (rule) => {
    rules[rule] = (rules[rule] || 0) + 1;
    count += 1;
  };

  const activeStack = new WeakSet();

  function walk(val) {
    if (val === null || val === undefined) return val;
    if (typeof val === 'string') return redactString(val, recordRule);
    if (typeof val === 'number' || typeof val === 'boolean') return val;
    if (typeof val === 'bigint') return val.toString();
    if (typeof val === 'function') return '[Function]';
    if (val instanceof Date) return val.toISOString();

    if (typeof val !== 'object') return String(val);

    if (activeStack.has(val)) return '[Circular]';
    activeStack.add(val);

    try {
      if (val instanceof Error) {
        return {
          name: val.name,
          message: redactString(val.message || '', recordRule),
          stack: redactString(val.stack || '', recordRule),
        };
      }

      if (Array.isArray(val)) {
        return val.map((item) => walk(item));
      }

      const copy = {};
      for (const [k, v] of Object.entries(val)) {
        if (isSensitiveKey(k)) {
          if (v !== null && v !== undefined && v !== '' && !(typeof v === 'string' && v.includes('[REDACTED:'))) {
            copy[k] = redactSensitiveKeyValue(k, v, recordRule);
          } else {
            copy[k] = v;
          }
        } else {
          copy[k] = walk(v);
        }
      }
      return copy;
    } finally {
      activeStack.delete(val);
    }
  }

  const value = walk(input);
  return { value, count, rules };
}
