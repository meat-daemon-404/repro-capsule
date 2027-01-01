/**
 * Deterministic secret, JWT, and PII redactor for forensic bug capsules.
 * Recursively scrubs Bearer/Basic tokens, JWTs, API keys, cookies,
 * Authorization headers, private key blocks, query secrets, password fields,
 * and optional PII (email, phone, SSN, credit card, CN ID, URL credentials)
 * while emitting a zero-secret audit ledger without mutating caller inputs.
 */

import crypto from 'node:crypto';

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
    name: 'url-credentials',
    category: 'secret',
    regex: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|https?):\/\/[^:\s/@]+:)([^@\s/]{2,})(@)/gi,
    replace: (_, prefix, _secret, at) => `${prefix}[REDACTED:url-password]${at}`,
  },
  {
    name: 'inline-password',
    category: 'field',
    regex: /(["']?(?:password|passwd|pwd|client_secret|api_key|apikey)["']?\s*[:=]\s*)(?:"([^"]+)"|'([^']+)'|([^\s&,;}"']+))/gi,
    replace: (match, prefix, dq, sq) => {
      if (dq !== undefined) return `${prefix}"[REDACTED:secret-field]"`;
      if (sq !== undefined) return `${prefix}'[REDACTED:secret-field]'`;
      return `${prefix}[REDACTED:secret-field]`;
    },
  },
];

function passesLuhn(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const PII_RULES = [
  {
    name: 'pii-email',
    category: 'pii',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replace: () => '[REDACTED:email]',
  },
  {
    name: 'pii-ssn',
    category: 'pii',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    replace: () => '[REDACTED:ssn]',
  },
  {
    name: 'pii-cn-id',
    category: 'pii',
    regex: /\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b/g,
    replace: () => '[REDACTED:cn-id]',
  },
  {
    name: 'pii-phone',
    category: 'pii',
    regex: /(?<!\d)(?:\+\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]\d{3}[\s-]\d{4}|1[3-9]\d{9})(?!\d)/g,
    replace: () => '[REDACTED:phone]',
  },
  {
    name: 'pii-credit-card',
    category: 'pii',
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validate: (match) => {
      const digits = match.replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      return passesLuhn(digits);
    },
    replace: () => '[REDACTED:card-pan]',
  },
];

function ruleCategory(ruleName) {
  if (
    ruleName.startsWith('pii-') ||
    ruleName === 'field:ssn' ||
    ruleName === 'field:credit_card' ||
    ruleName === 'field:creditcard' ||
    ruleName === 'field:card_number' ||
    ruleName === 'field:cardnumber' ||
    ruleName === 'field:cvv' ||
    ruleName === 'field:cvc'
  ) {
    return 'pii';
  }
  if (ruleName === 'jwt' || ruleName === 'bearer-token') return 'jwt';
  if (ruleName.startsWith('header-')) return 'header';
  if (ruleName.startsWith('field')) return 'field';
  return 'secret';
}

function makePreview(raw) {
  const s = String(raw ?? '');
  if (s.length <= 6) return '***';
  return `${s.slice(0, 2)}***${s.slice(-2)} (len=${s.length})`;
}

function hashPrefix(raw) {
  return crypto.createHash('sha256').update(String(raw ?? ''), 'utf8').digest('hex').slice(0, 8);
}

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
 * Scrub secrets (and optionally PII) from a string value and record rule counts.
 * @param {string} str
 * @param {(rule: string, rawMatch?: string) => void} [onMatch]
 * @param {{ includePii?: boolean }} [options]
 * @returns {string}
 */
export function redactString(str, onMatch, options = {}) {
  if (typeof str !== 'string' || str.length === 0) return str;
  const activeRules = options.includePii ? [...STRING_RULES, ...PII_RULES] : STRING_RULES;
  let out = str;
  const hasPemMarker = out.includes('PRIVATE KEY');
  for (const rule of activeRules) {
    if (rule.name === 'private-key' && !hasPemMarker) continue;
    rule.regex.lastIndex = 0;
    const matchedRaws = [];
    out = out.replace(rule.regex, (...args) => {
      const fullMatch = args[0];
      if (fullMatch.includes('[REDACTED:')) return fullMatch;
      if (rule.validate && !rule.validate(fullMatch)) return fullMatch;
      matchedRaws.push(fullMatch);
      return rule.replace(...args);
    });
    if (matchedRaws.length > 0 && onMatch) {
      for (const raw of matchedRaws) {
        onMatch(rule.name, raw);
      }
    }
  }
  return out;
}

/**
 * Recursively redact an arbitrary value, returning a clean clone plus stats.
 * Pass `{ includePii: true }` to also scrub email, phone, SSN, CN ID, and Luhn credit cards.
 * @template T
 * @param {T} input
 * @param {{ includePii?: boolean, includeLedger?: boolean }} [options]
 * @returns {{ value: T, count: number, rules: Record<string, number>, ledger?: Array<object>, summary?: object }}
 */
export function redactDeep(input, options = {}) {
  const includePii = Boolean(options.includePii);
  const includeLedger = Boolean(options.includeLedger);
  const rules = {};
  const ledger = [];
  const byCategory = {};
  const touchedPaths = new Set();
  let count = 0;

  const recordRule = (rule, jsonPath = '$', rawMatch = '') => {
    rules[rule] = (rules[rule] || 0) + 1;
    count += 1;
    if (includeLedger) {
      const category = ruleCategory(rule);
      byCategory[category] = (byCategory[category] || 0) + 1;
      touchedPaths.add(jsonPath);
      ledger.push({
        id: `red_${count}`,
        path: jsonPath,
        rule,
        category,
        preview: makePreview(rawMatch),
        sha256Prefix: hashPrefix(rawMatch),
      });
    }
  };

  const activeStack = new WeakSet();

  function walk(val, jsonPath) {
    if (val === null || val === undefined) return val;
    if (typeof val === 'string') {
      return redactString(val, (rule, raw) => recordRule(rule, jsonPath, raw), { includePii });
    }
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
          message: redactString(val.message || '', (r, m) => recordRule(r, `${jsonPath}.message`, m), { includePii }),
          stack: redactString(val.stack || '', (r, m) => recordRule(r, `${jsonPath}.stack`, m), { includePii }),
        };
      }

      if (Array.isArray(val)) {
        return val.map((item, idx) => walk(item, `${jsonPath}[${idx}]`));
      }

      const copy = {};
      for (const [k, v] of Object.entries(val)) {
        const childPath = /^[A-Za-z_$][\w$]*$/.test(k) ? `${jsonPath}.${k}` : `${jsonPath}[${JSON.stringify(k)}]`;
        if (isSensitiveKey(k)) {
          if (v !== null && v !== undefined && v !== '' && !(typeof v === 'string' && v.includes('[REDACTED:'))) {
            const rawStr = typeof v === 'string' ? v : JSON.stringify(v);
            copy[k] = redactSensitiveKeyValue(k, v, (r) => recordRule(r, childPath, rawStr));
          } else {
            copy[k] = v;
          }
        } else {
          copy[k] = walk(v, childPath);
        }
      }
      return copy;
    } finally {
      activeStack.delete(val);
    }
  }

  const value = walk(input, '$');
  if (includeLedger) {
    return {
      value,
      count,
      rules,
      ledger,
      summary: {
        totalRedactions: count,
        totalPaths: touchedPaths.size,
        byCategory,
        byRule: { ...rules },
      },
    };
  }
  return { value, count, rules };
}

/**
 * Convenience helper enabling both secret/JWT and PII redaction with a full
 * zero-secret audit ledger (path, rule, category, masked preview, sha256Prefix).
 */
export function redactWithAuditLedger(input, options = {}) {
  return redactDeep(input, {
    includePii: options.includePii !== false,
    includeLedger: true,
  });
}
