/**
 * Privacy & Secret Detection Engine for HAR 1.2 traces.
 * Scans headers, cookies, query strings, URLs, request/response bodies,
 * redirect URLs, and server IPs for credentials, tokens, and PII.
 */

export const FINDING_CATEGORIES = {
  auth_header: {
    id: 'auth_header',
    label: 'Auth & API Headers',
    severity: 'high',
    tokenLabel: 'AUTH_HEADER',
    description: 'Authorization, API key, CSRF, and session headers.',
  },
  cookie: {
    id: 'cookie',
    label: 'Cookies & Sessions',
    severity: 'high',
    tokenLabel: 'COOKIE',
    description: 'Cookie and Set-Cookie headers plus structured cookie arrays.',
  },
  jwt: {
    id: 'jwt',
    label: 'JWT Tokens',
    severity: 'high',
    tokenLabel: 'JWT',
    description: 'JSON Web Tokens (eyJ...) in headers, URLs, or payloads.',
  },
  api_key: {
    id: 'api_key',
    label: 'API Keys & Secrets',
    severity: 'high',
    tokenLabel: 'SECRET_KEY',
    description: 'Cloud/SaaS keys (AWS, GitHub, Stripe, Slack, Google, Bearer) and secret tokens.',
  },
  credential_field: {
    id: 'credential_field',
    label: 'Passwords & Secret Fields',
    severity: 'high',
    tokenLabel: 'CREDENTIAL',
    description: 'Sensitive JSON, form, or query parameters (password, token, secret, refresh_token, etc.).',
  },
  email: {
    id: 'email',
    label: 'Email Addresses',
    severity: 'medium',
    tokenLabel: 'EMAIL',
    description: 'Personal or corporate email addresses in URLs, headers, or bodies.',
  },
  ip_address: {
    id: 'ip_address',
    label: 'IP Addresses',
    severity: 'low',
    tokenLabel: 'IP_ADDR',
    description: 'IPv4 addresses in serverIPAddress, X-Forwarded-For, headers, or payloads.',
  },
  custom: {
    id: 'custom',
    label: 'Custom Rules',
    severity: 'medium',
    tokenLabel: 'CUSTOM',
    description: 'User-defined custom regex patterns or header names.',
  },
};

export const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'apikey',
  'x-auth-token',
  'x-access-token',
  'x-refresh-token',
  'x-session-token',
  'x-session-id',
  'x-csrf-token',
  'x-xsrf-token',
  'csrf-token',
  'x-secret-key',
  'x-amz-security-token',
  'x-goog-api-key',
  'private-token',
]);

export const COOKIE_HEADER_NAMES = new Set([
  'cookie',
  'set-cookie',
]);

export const SENSITIVE_FIELD_REGEX = /^(pass(word|wd|phrase)?|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?(id|token|key)?|token|jwt|private[_-]?key|bearer|csrf[_-]?token|xsrf[_-]?token|credit[_-]?card|card[_-]?number|cvv|cvc|ssn)$/i;

// Ordered carefully so structured tokens (JWT, provider keys) are detected reliably
export const VALUE_PATTERNS = {
  jwt: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  api_key: /\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|pk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sq0(?:atp|csp)-[0-9A-Za-z_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/g,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  ip_address: /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
};

export const DEFAULT_SCAN_CONFIG = {
  categories: {
    auth_header: true,
    cookie: true,
    jwt: true,
    api_key: true,
    credential_field: true,
    email: true,
    ip_address: true,
    custom: true,
  },
  customHeaders: [],   // e.g. ['x-tenant-secret']
  customPatterns: [],  // e.g. ['ACME-[0-9]{6}']
};

/**
 * Compile user-supplied custom regex strings safely. Invalid regexes are returned in `errors`.
 * @param {string[]} patternStrings
 */
export function compileCustomPatterns(patternStrings = []) {
  const compiled = [];
  const errors = [];
  for (const raw of patternStrings) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) continue;
    try {
      compiled.push({ source: trimmed, regex: new RegExp(trimmed, 'g') });
    } catch (err) {
      errors.push({ pattern: trimmed, error: err.message });
    }
  }
  return { compiled, errors };
}

/**
 * Mask a preview snippet so the audit table shows context without dumping huge strings.
 */
function previewValue(val) {
  const s = String(val ?? '');
  if (s.length <= 44) return s;
  return `${s.slice(0, 22)}...${s.slice(-14)}`;
}

function scanTextForPatterns(text, enabled, customRegexes, recordFn, location) {
  if (!text || typeof text !== 'string') return;
  // Avoid scanning massive multi-megabyte binary/minified blobs beyond 512KB per field for responsiveness
  const sample = text.length > 512_000 ? text.slice(0, 512_000) : text;

  const check = (category, regex) => {
    regex.lastIndex = 0;
    let m;
    let count = 0;
    while ((m = regex.exec(sample)) !== null && count < 50) {
      if (m[0].length === 0) {
        regex.lastIndex++;
        continue;
      }
      recordFn(category, location, m[0]);
      count++;
    }
  };

  if (enabled.jwt) check('jwt', VALUE_PATTERNS.jwt);
  if (enabled.api_key) check('api_key', VALUE_PATTERNS.api_key);
  if (enabled.email) check('email', VALUE_PATTERNS.email);
  if (enabled.ip_address) check('ip_address', VALUE_PATTERNS.ip_address);
  if (enabled.custom && customRegexes.length > 0) {
    for (const item of customRegexes) {
      check('custom', item.regex);
    }
  }
}

function scanJsonFields(obj, pathPrefix, enabled, recordFn) {
  if (obj === null || obj === undefined || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length && i < 200; i++) {
      scanJsonFields(obj[i], `${pathPrefix}[${i}]`, enabled, recordFn);
    }
    return;
  }
  for (const [key, val] of Object.entries(obj)) {
    const nextPath = pathPrefix ? `${pathPrefix}.${key}` : key;
    if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(key) && val !== null && val !== undefined && val !== '') {
      if (typeof val === 'string' || typeof val === 'number') {
        recordFn('credential_field', nextPath, String(val));
      }
    }
    if (val && typeof val === 'object') {
      scanJsonFields(val, nextPath, enabled, recordFn);
    }
  }
}

/**
 * Scan a single normalized HAR entry for sensitive data.
 * @param {object} entry - Normalized entry from parseHar()
 * @param {object} config - Scan configuration
 */
export function scanEntry(entry, config = DEFAULT_SCAN_CONFIG) {
  const enabled = { ...DEFAULT_SCAN_CONFIG.categories, ...(config?.categories || {}) };
  const customHeaderSet = new Set(
    (config?.customHeaders || []).map((h) => String(h || '').trim().toLowerCase()).filter(Boolean)
  );
  const { compiled: customRegexes } = compileCustomPatterns(config?.customPatterns || []);

  const findings = [];
  const seenKeys = new Set();

  const record = (category, location, rawValue) => {
    const valStr = String(rawValue ?? '');
    if (!valStr) return;
    // Deduplicate identical category + location + value within the same entry
    const dedupeKey = `${category}|${location}|${valStr}`;
    if (seenKeys.has(dedupeKey)) return;
    seenKeys.add(dedupeKey);

    findings.push({
      entryIndex: entry.index,
      entryId: entry.id,
      category,
      severity: FINDING_CATEGORIES[category]?.severity || 'medium',
      location,
      preview: previewValue(valStr),
      length: valStr.length,
    });
  };

  // 1. Headers (Request & Response)
  const scanHeaders = (headers, side) => {
    for (const h of headers) {
      const name = String(h?.name || '');
      const lower = name.toLowerCase();
      const val = String(h?.value || '');
      if (!val) continue;

      if (enabled.cookie && COOKIE_HEADER_NAMES.has(lower)) {
        record('cookie', `${side}.header.${name}`, val);
      } else if (enabled.auth_header && SENSITIVE_HEADER_NAMES.has(lower)) {
        record('auth_header', `${side}.header.${name}`, val);
      } else if (enabled.custom && customHeaderSet.has(lower)) {
        record('custom', `${side}.header.${name}`, val);
      }

      // Also scan header values for embedded JWTs, API keys, emails, IPs, custom patterns
      scanTextForPatterns(val, enabled, customRegexes, record, `${side}.header.${name}`);
    }
  };
  scanHeaders(entry.requestHeaders, 'request');
  scanHeaders(entry.responseHeaders, 'response');

  // 2. Structured Cookies
  if (enabled.cookie) {
    for (const c of entry.requestCookies) {
      if (c?.value) record('cookie', `request.cookie.${c.name || 'unnamed'}`, c.value);
    }
    for (const c of entry.responseCookies) {
      if (c?.value) record('cookie', `response.cookie.${c.name || 'unnamed'}`, c.value);
    }
  }

  // 3. Query Parameters & URL
  for (const q of entry.queryString) {
    const qName = String(q?.name || '');
    const qVal = String(q?.value || '');
    if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(qName) && qVal) {
      record('credential_field', `request.query.${qName}`, qVal);
    }
    scanTextForPatterns(qVal, enabled, customRegexes, record, `request.query.${qName}`);
  }
  scanTextForPatterns(entry.url, enabled, customRegexes, record, 'request.url');
  if (entry.redirectURL) {
    scanTextForPatterns(entry.redirectURL, enabled, customRegexes, record, 'response.redirectURL');
  }

  // 4. Server IP Address
  if (enabled.ip_address && entry.serverIPAddress) {
    record('ip_address', 'entry.serverIPAddress', entry.serverIPAddress);
  }

  // 5. Request Body (postData)
  if (entry.postData) {
    if (Array.isArray(entry.postData.params)) {
      for (const p of entry.postData.params) {
        const pName = String(p?.name || '');
        const pVal = String(p?.value || '');
        if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(pName) && pVal) {
          record('credential_field', `request.postData.param.${pName}`, pVal);
        }
        scanTextForPatterns(pVal, enabled, customRegexes, record, `request.postData.param.${pName}`);
      }
    }
    if (typeof entry.postData.text === 'string' && entry.postData.text.length > 0) {
      const text = entry.postData.text;
      scanTextForPatterns(text, enabled, customRegexes, record, 'request.postData.text');
      const mime = (entry.postData.mimeType || '').toLowerCase();
      if (mime.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
        try {
          const parsed = JSON.parse(text);
          scanJsonFields(parsed, 'request.body', enabled, record);
        } catch {
          // Not valid JSON, pattern scan already covered it
        }
      } else if (mime.includes('x-www-form-urlencoded')) {
        try {
          const params = new URLSearchParams(text);
          for (const [k, v] of params.entries()) {
            if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(k) && v) {
              record('credential_field', `request.form.${k}`, v);
            }
          }
        } catch {
          // Ignore malformed form strings
        }
      }
    }
  }

  // 6. Response Body (non-base64 text)
  if (entry.responseContent && typeof entry.responseContent.text === 'string' && entry.responseContent.encoding !== 'base64') {
    const text = entry.responseContent.text;
    scanTextForPatterns(text, enabled, customRegexes, record, 'response.content.text');
    const mime = (entry.responseContent.mimeType || '').toLowerCase();
    if (mime.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
      try {
        const parsed = JSON.parse(text);
        scanJsonFields(parsed, 'response.body', enabled, record);
      } catch {
        // Ignore malformed JSON
      }
    }
  }

  return findings;
}

/**
 * Scan an entire parsed HAR document and return categorized findings and per-entry counts.
 * @param {object} parsedHar
 * @param {object} config
 */
export function scanHar(parsedHar, config = DEFAULT_SCAN_CONFIG) {
  const { errors: customPatternErrors } = compileCustomPatterns(config?.customPatterns || []);
  const allFindings = [];
  const byCategory = {};
  const byEntry = new Map();

  for (const key of Object.keys(FINDING_CATEGORIES)) {
    byCategory[key] = 0;
  }

  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let affectedEntries = 0;

  for (const entry of parsedHar.entries) {
    const entryFindings = scanEntry(entry, config);
    if (entryFindings.length > 0) {
      affectedEntries++;
      byEntry.set(entry.index, entryFindings);
      for (const f of entryFindings) {
        allFindings.push(f);
        byCategory[f.category] = (byCategory[f.category] || 0) + 1;
        if (f.severity === 'high') highCount++;
        else if (f.severity === 'medium') mediumCount++;
        else lowCount++;
      }
    } else {
      byEntry.set(entry.index, []);
    }
  }

  return {
    totalFindings: allFindings.length,
    affectedEntries,
    severityCounts: { high: highCount, medium: mediumCount, low: lowCount },
    byCategory,
    byEntry,
    findings: allFindings,
    customPatternErrors,
  };
}
