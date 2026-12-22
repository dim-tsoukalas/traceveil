/**
 * Immutable HAR 1.2 Sanitizer & Redaction Engine.
 * Supports three redaction modes:
 *  - 'mask': Replaces sensitive data with readable typed placeholders ([REDACTED:JWT])
 *  - 'pseudonymize': Replaces sensitive data with salted deterministic hashes ([JWT:a3f8c219])
 *  - 'strip': Removes sensitive headers/cookies completely and masks inline tokens
 *
 * Also supports optional response body stripping (all bodies or binary/base64 bodies)
 * and generates structured before/after change records for human audit.
 */

import { pseudonymize, generateSalt } from './hash.js';
import {
  FINDING_CATEGORIES,
  SENSITIVE_HEADER_NAMES,
  COOKIE_HEADER_NAMES,
  SENSITIVE_FIELD_REGEX,
  VALUE_PATTERNS,
  DEFAULT_SCAN_CONFIG,
  compileCustomPatterns,
} from './scanner.js';

export const DEFAULT_SANITIZE_OPTIONS = {
  ...DEFAULT_SCAN_CONFIG,
  mode: 'pseudonymize', // 'mask' | 'pseudonymize' | 'strip'
  salt: '',             // Auto-generated per session if empty
  stripBinaryBodies: false,
  stripAllResponseBodies: false,
};

function makeReplacement(rawValue, category, mode, salt) {
  const label = FINDING_CATEGORIES[category]?.tokenLabel || 'REDACTED';
  if (mode === 'pseudonymize') {
    return pseudonymize(String(rawValue), label, salt);
  }
  return `[REDACTED:${label}]`;
}

function redactCookieHeaderString(headerVal, mode, salt) {
  // Preserve cookie names for debugging while redacting values,
  // e.g. "session_id=abc123; theme=dark" -> "session_id=[COOKIE:xxxx]; theme=[COOKIE:yyyy]"
  const parts = String(headerVal).split(';');
  return parts
    .map((part) => {
      const idx = part.indexOf('=');
      if (idx === -1) return part;
      const name = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      const lowerName = name.toLowerCase();
      // Preserve standard Set-Cookie attribute directives
      if (
        lowerName === 'path' ||
        lowerName === 'domain' ||
        lowerName === 'expires' ||
        lowerName === 'max-age' ||
        lowerName === 'samesite' ||
        lowerName === 'priority'
      ) {
        return part;
      }
      if (!val) return part;
      const leadingSpace = part.startsWith(' ') ? ' ' : '';
      return `${leadingSpace}${name}=${makeReplacement(val, 'cookie', mode, salt)}`;
    })
    .join(';');
}

function redactTextPatterns(text, enabled, customRegexes, mode, salt) {
  if (!text || typeof text !== 'string') return { text, count: 0 };
  let out = text;
  let count = 0;

  const applyRegex = (category, regex) => {
    regex.lastIndex = 0;
    out = out.replace(regex, (match) => {
      count++;
      return makeReplacement(match, category, mode, salt);
    });
  };

  if (enabled.jwt) applyRegex('jwt', VALUE_PATTERNS.jwt);
  if (enabled.api_key) applyRegex('api_key', VALUE_PATTERNS.api_key);
  if (enabled.email) applyRegex('email', VALUE_PATTERNS.email);
  if (enabled.ip_address) applyRegex('ip_address', VALUE_PATTERNS.ip_address);
  if (enabled.custom && customRegexes.length > 0) {
    for (const item of customRegexes) {
      applyRegex('custom', item.regex);
    }
  }

  return { text: out, count };
}

function redactJsonObject(obj, enabled, customRegexes, mode, salt, counter) {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj === 'string') {
    const res = redactTextPatterns(obj, enabled, customRegexes, mode, salt);
    counter.count += res.count;
    return res.text;
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => redactJsonObject(item, enabled, customRegexes, mode, salt, counter));
  }
  if (typeof obj === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(k) && (typeof v === 'string' || typeof v === 'number') && String(v).length > 0) {
        counter.count++;
        out[k] = makeReplacement(String(v), 'credential_field', mode, salt);
      } else {
        out[k] = redactJsonObject(v, enabled, customRegexes, mode, salt, counter);
      }
    }
    return out;
  }
  return obj;
}

function redactUrlString(rawUrl, enabled, customRegexes, mode, salt) {
  if (!rawUrl || typeof rawUrl !== 'string') return { url: rawUrl, count: 0 };
  let count = 0;
  let working = rawUrl;

  // Redact sensitive query parameter values by key name while keeping URL readable
  const qIndex = working.indexOf('?');
  if (qIndex !== -1) {
    const hashIndex = working.indexOf('#', qIndex);
    const base = working.slice(0, qIndex);
    const queryPart = hashIndex === -1 ? working.slice(qIndex + 1) : working.slice(qIndex + 1, hashIndex);
    const hashPart = hashIndex === -1 ? '' : working.slice(hashIndex);

    const rewrittenPairs = queryPart.split('&').map((pair) => {
      if (!pair) return pair;
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) return pair;
      const rawKey = pair.slice(0, eqIdx);
      const rawVal = pair.slice(eqIdx + 1);
      let decodedKey = rawKey;
      let decodedVal = rawVal;
      try {
        decodedKey = decodeURIComponent(rawKey);
        decodedVal = decodeURIComponent(rawVal);
      } catch {
        // Keep raw if malformed percent encoding
      }

      if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(decodedKey) && decodedVal) {
        count++;
        return `${rawKey}=${encodeURIComponent(makeReplacement(decodedVal, 'credential_field', mode, salt))}`;
      }
      const pat = redactTextPatterns(decodedVal, enabled, customRegexes, mode, salt);
      if (pat.count > 0) {
        count += pat.count;
        return `${rawKey}=${encodeURIComponent(pat.text)}`;
      }
      return pair;
    });

    working = `${base}?${rewrittenPairs.join('&')}${hashPart}`;
  }

  // Also redact patterns in path/host/hash (e.g. emails or IPs in URL path)
  const pathCheck = redactTextPatterns(working, enabled, customRegexes, mode, salt);
  count += pathCheck.count;
  return { url: pathCheck.text, count };
}

/**
 * Sanitize a single raw HAR entry immutably and collect change diff records.
 * @param {object} rawEntry
 * @param {number} entryIndex
 * @param {object} options
 */
export function sanitizeEntry(rawEntry, entryIndex, options = DEFAULT_SANITIZE_OPTIONS) {
  const mode = options.mode || 'pseudonymize';
  const salt = options.salt || generateSalt();
  const enabled = { ...DEFAULT_SCAN_CONFIG.categories, ...(options.categories || {}) };
  const customHeaderSet = new Set(
    (options.customHeaders || []).map((h) => String(h || '').trim().toLowerCase()).filter(Boolean)
  );
  const { compiled: customRegexes } = compileCustomPatterns(options.customPatterns || []);

  // Deep clone entry so original stays untouched
  const cloned = JSON.parse(JSON.stringify(rawEntry));
  const changes = [];

  const recordChange = (field, before, after, category) => {
    if (before === after) return;
    changes.push({
      entryIndex,
      field,
      category,
      before: String(before),
      after: String(after),
    });
  };

  // Helper for headers
  const processHeaders = (headers, side) => {
    if (!Array.isArray(headers)) return headers;
    const nextHeaders = [];

    for (const h of headers) {
      const name = String(h?.name || '');
      const lower = name.toLowerCase();
      const val = String(h?.value || '');

      if (enabled.cookie && COOKIE_HEADER_NAMES.has(lower)) {
        if (mode === 'strip') {
          recordChange(`${side}.header.${name}`, val, '(removed header)', 'cookie');
          continue;
        }
        const redacted = redactCookieHeaderString(val, mode, salt);
        recordChange(`${side}.header.${name}`, val, redacted, 'cookie');
        nextHeaders.push({ ...h, value: redacted });
        continue;
      }

      if (enabled.auth_header && SENSITIVE_HEADER_NAMES.has(lower)) {
        if (mode === 'strip') {
          recordChange(`${side}.header.${name}`, val, '(removed header)', 'auth_header');
          continue;
        }
        // Preserve scheme prefix like "Bearer " or "Basic " for readability
        const schemeMatch = val.match(/^(Bearer|Basic|Digest|Token|ApiKey)\s+(.+)$/i);
        const redacted = schemeMatch
          ? `${schemeMatch[1]} ${makeReplacement(schemeMatch[2], 'auth_header', mode, salt)}`
          : makeReplacement(val, 'auth_header', mode, salt);
        recordChange(`${side}.header.${name}`, val, redacted, 'auth_header');
        nextHeaders.push({ ...h, value: redacted });
        continue;
      }

      if (enabled.custom && customHeaderSet.has(lower)) {
        if (mode === 'strip') {
          recordChange(`${side}.header.${name}`, val, '(removed header)', 'custom');
          continue;
        }
        const redacted = makeReplacement(val, 'custom', mode, salt);
        recordChange(`${side}.header.${name}`, val, redacted, 'custom');
        nextHeaders.push({ ...h, value: redacted });
        continue;
      }

      const pat = redactTextPatterns(val, enabled, customRegexes, mode, salt);
      if (pat.count > 0) {
        recordChange(`${side}.header.${name}`, val, pat.text, 'pattern');
        nextHeaders.push({ ...h, value: pat.text });
      } else {
        nextHeaders.push(h);
      }
    }

    return nextHeaders;
  };

  // 1. Request fields
  if (cloned.request) {
    cloned.request.headers = processHeaders(cloned.request.headers, 'request');

    if (enabled.cookie && Array.isArray(cloned.request.cookies)) {
      if (mode === 'strip') {
        if (cloned.request.cookies.length > 0) {
          recordChange('request.cookies', `${cloned.request.cookies.length} cookies`, '(removed)', 'cookie');
        }
        cloned.request.cookies = [];
      } else {
        cloned.request.cookies = cloned.request.cookies.map((c) => {
          if (!c?.value) return c;
          const nextVal = makeReplacement(c.value, 'cookie', mode, salt);
          recordChange(`request.cookie.${c.name || 'unnamed'}`, c.value, nextVal, 'cookie');
          return { ...c, value: nextVal };
        });
      }
    }

    if (typeof cloned.request.url === 'string') {
      const res = redactUrlString(cloned.request.url, enabled, customRegexes, mode, salt);
      if (res.count > 0) {
        recordChange('request.url', cloned.request.url, res.url, 'url');
        cloned.request.url = res.url;
      }
    }

    if (Array.isArray(cloned.request.queryString)) {
      cloned.request.queryString = cloned.request.queryString.map((q) => {
        const qName = String(q?.name || '');
        const qVal = String(q?.value || '');
        if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(qName) && qVal) {
          const nextVal = makeReplacement(qVal, 'credential_field', mode, salt);
          recordChange(`request.query.${qName}`, qVal, nextVal, 'credential_field');
          return { ...q, value: nextVal };
        }
        const pat = redactTextPatterns(qVal, enabled, customRegexes, mode, salt);
        if (pat.count > 0) {
          recordChange(`request.query.${qName}`, qVal, pat.text, 'pattern');
          return { ...q, value: pat.text };
        }
        return q;
      });
    }

    if (cloned.request.postData) {
      if (Array.isArray(cloned.request.postData.params)) {
        cloned.request.postData.params = cloned.request.postData.params.map((p) => {
          const pName = String(p?.name || '');
          const pVal = String(p?.value || '');
          if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(pName) && pVal) {
            const nextVal = makeReplacement(pVal, 'credential_field', mode, salt);
            recordChange(`request.postData.param.${pName}`, pVal, nextVal, 'credential_field');
            return { ...p, value: nextVal };
          }
          const pat = redactTextPatterns(pVal, enabled, customRegexes, mode, salt);
          if (pat.count > 0) {
            recordChange(`request.postData.param.${pName}`, pVal, pat.text, 'pattern');
            return { ...p, value: pat.text };
          }
          return p;
        });
      }

      if (typeof cloned.request.postData.text === 'string' && cloned.request.postData.text.length > 0) {
        const beforeText = cloned.request.postData.text;
        const mime = (cloned.request.postData.mimeType || '').toLowerCase();
        let afterText = beforeText;

        if (mime.includes('json') || beforeText.trim().startsWith('{') || beforeText.trim().startsWith('[')) {
          try {
            const parsed = JSON.parse(beforeText);
            const counter = { count: 0 };
            const sanitizedObj = redactJsonObject(parsed, enabled, customRegexes, mode, salt, counter);
            if (counter.count > 0) {
              afterText = JSON.stringify(sanitizedObj, null, 2);
            }
          } catch {
            afterText = redactTextPatterns(beforeText, enabled, customRegexes, mode, salt).text;
          }
        } else if (mime.includes('x-www-form-urlencoded')) {
          try {
            const params = new URLSearchParams(beforeText);
            let modified = false;
            const outParams = new URLSearchParams();
            for (const [k, v] of params.entries()) {
              if (enabled.credential_field && SENSITIVE_FIELD_REGEX.test(k) && v) {
                outParams.append(k, makeReplacement(v, 'credential_field', mode, salt));
                modified = true;
              } else {
                const pat = redactTextPatterns(v, enabled, customRegexes, mode, salt);
                outParams.append(k, pat.text);
                if (pat.count > 0) modified = true;
              }
            }
            if (modified) afterText = outParams.toString();
          } catch {
            afterText = redactTextPatterns(beforeText, enabled, customRegexes, mode, salt).text;
          }
        } else {
          afterText = redactTextPatterns(beforeText, enabled, customRegexes, mode, salt).text;
        }

        if (afterText !== beforeText) {
          recordChange('request.postData.text', beforeText, afterText, 'body');
          cloned.request.postData.text = afterText;
        }
      }
    }
  }

  // 2. Response fields
  if (cloned.response) {
    cloned.response.headers = processHeaders(cloned.response.headers, 'response');

    if (enabled.cookie && Array.isArray(cloned.response.cookies)) {
      if (mode === 'strip') {
        if (cloned.response.cookies.length > 0) {
          recordChange('response.cookies', `${cloned.response.cookies.length} cookies`, '(removed)', 'cookie');
        }
        cloned.response.cookies = [];
      } else {
        cloned.response.cookies = cloned.response.cookies.map((c) => {
          if (!c?.value) return c;
          const nextVal = makeReplacement(c.value, 'cookie', mode, salt);
          recordChange(`response.cookie.${c.name || 'unnamed'}`, c.value, nextVal, 'cookie');
          return { ...c, value: nextVal };
        });
      }
    }

    if (typeof cloned.response.redirectURL === 'string' && cloned.response.redirectURL.length > 0) {
      const res = redactUrlString(cloned.response.redirectURL, enabled, customRegexes, mode, salt);
      if (res.count > 0) {
        recordChange('response.redirectURL', cloned.response.redirectURL, res.url, 'url');
        cloned.response.redirectURL = res.url;
      }
    }

    if (cloned.response.content && typeof cloned.response.content.text === 'string') {
      const isBase64 = cloned.response.content.encoding === 'base64';
      if (options.stripAllResponseBodies) {
        recordChange(
          'response.content.text',
          `(${cloned.response.content.text.length} chars)`,
          '[STRIPPED_RESPONSE_BODY]',
          'body'
        );
        cloned.response.content.text = '[STRIPPED_RESPONSE_BODY]';
        delete cloned.response.content.encoding;
      } else if (options.stripBinaryBodies && isBase64) {
        recordChange(
          'response.content.text',
          `(base64, ${cloned.response.content.text.length} chars)`,
          '[STRIPPED_BINARY_BODY]',
          'body'
        );
        cloned.response.content.text = '[STRIPPED_BINARY_BODY]';
        delete cloned.response.content.encoding;
      } else if (!isBase64 && cloned.response.content.text.length > 0) {
        const beforeText = cloned.response.content.text;
        const mime = (cloned.response.content.mimeType || '').toLowerCase();
        let afterText = beforeText;

        if (mime.includes('json') || beforeText.trim().startsWith('{') || beforeText.trim().startsWith('[')) {
          try {
            const parsed = JSON.parse(beforeText);
            const counter = { count: 0 };
            const sanitizedObj = redactJsonObject(parsed, enabled, customRegexes, mode, salt, counter);
            if (counter.count > 0) {
              afterText = JSON.stringify(sanitizedObj, null, 2);
            }
          } catch {
            afterText = redactTextPatterns(beforeText, enabled, customRegexes, mode, salt).text;
          }
        } else {
          afterText = redactTextPatterns(beforeText, enabled, customRegexes, mode, salt).text;
        }

        if (afterText !== beforeText) {
          recordChange('response.content.text', beforeText, afterText, 'body');
          cloned.response.content.text = afterText;
        }
      }
    }
  }

  // 3. Server IP
  if (enabled.ip_address && cloned.serverIPAddress) {
    const nextIp = makeReplacement(cloned.serverIPAddress, 'ip_address', mode, salt);
    recordChange('entry.serverIPAddress', cloned.serverIPAddress, nextIp, 'ip_address');
    cloned.serverIPAddress = nextIp;
  }

  return { entry: cloned, changes };
}

/**
 * Sanitize an entire raw HAR 1.2 document immutably.
 * @param {object} rawHar
 * @param {object} options
 */
export function sanitizeHar(rawHar, options = DEFAULT_SANITIZE_OPTIONS) {
  const effectiveSalt = options.salt || generateSalt();
  const mergedOptions = {
    ...DEFAULT_SANITIZE_OPTIONS,
    ...options,
    categories: {
      ...DEFAULT_SCAN_CONFIG.categories,
      ...(options.categories || {}),
    },
    salt: effectiveSalt,
  };

  const out = JSON.parse(JSON.stringify(rawHar));
  const allChanges = [];
  const changesByEntry = new Map();

  out.log.entries = (out.log.entries || []).map((entry, idx) => {
    const { entry: cleanEntry, changes } = sanitizeEntry(entry, idx, mergedOptions);
    if (changes.length > 0) {
      changesByEntry.set(idx, changes);
      allChanges.push(...changes);
    } else {
      changesByEntry.set(idx, []);
    }
    return cleanEntry;
  });

  // Tag sanitized comment cleanly inside HAR 1.2 standard comment field
  out.log.comment = `Sanitized locally by TraceVeil (mode=${mergedOptions.mode}, changes=${allChanges.length})`;

  return {
    sanitizedHar: out,
    totalChanges: allChanges.length,
    modifiedEntries: Array.from(changesByEntry.values()).filter((c) => c.length > 0).length,
    changes: allChanges,
    changesByEntry,
    salt: effectiveSalt,
  };
}
