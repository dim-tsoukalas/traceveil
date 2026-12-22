/**
 * Automated Unit & Integration Test Suite for TraceVeil Core Modules.
 */

import { sha256Hex, pseudonymize, generateSalt } from '../src/core/hash.js';
import { parseHar, normalizeTimings, formatBytes, formatDuration } from '../src/core/har-parser.js';
import { scanHar, DEFAULT_SCAN_CONFIG } from '../src/core/scanner.js';
import { sanitizeHar } from '../src/core/sanitizer.js';
import { analyzeDiagnostics } from '../src/core/diagnostics.js';
import { toCurlCommand, toMarkdownReport, shellQuote } from '../src/core/exporter.js';
import { SAMPLE_TRACES } from '../src/data/samples.js';

const tests = [];

function test(name, fn) {
  tests.push({ name, fn });
}

function assert(cond, msg = 'Assertion failed') {
  if (!cond) throw new Error(msg);
}

function assertEqual(actual, expected, msg = '') {
  if (actual !== expected) {
    throw new Error(`${msg ? msg + ': ' : ''}Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

function assertThrows(fn, substring) {
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
    if (substring && !String(err.message).includes(substring)) {
      throw new Error(`Expected error containing "${substring}", got "${err.message}"`);
    }
  }
  if (!threw) throw new Error(`Expected function to throw${substring ? ` ("${substring}")` : ''}`);
}

/* 1. SHA-256 & Pseudonymization Tests */
test('sha256Hex matches official NIST FIPS 180-4 test vectors', () => {
  assertEqual(
    sha256Hex(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'empty string'
  );
  assertEqual(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'abc'
  );
  assertEqual(
    sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    'two-block message'
  );
  // Multi-byte UTF-8 check (verified against Python hashlib.sha256)
  assertEqual(
    sha256Hex('café'),
    '850f7dc43910ff890f8879c0ed26fe697c93a067ad93a7d50f466a7028a9bf4e',
    'utf-8 string'
  );
});

test('pseudonymize is deterministic for same salt and distinct across salts/values', () => {
  const a1 = pseudonymize('secret-token-1', 'JWT', 'saltA');
  const a2 = pseudonymize('secret-token-1', 'JWT', 'saltA');
  const b1 = pseudonymize('secret-token-2', 'JWT', 'saltA');
  const aDiffSalt = pseudonymize('secret-token-1', 'JWT', 'saltB');

  assertEqual(a1, a2, 'same input + salt should match');
  assert(a1.startsWith('[JWT:') && a1.endsWith(']'), 'format check');
  assert(a1 !== b1, 'different values must differ');
  assert(a1 !== aDiffSalt, 'different salts must differ');
  assertEqual(generateSalt(8).length, 16, 'salt hex length');
});

/* 2. HAR Parser Tests */
test('parseHar rejects empty, malformed, and non-HAR JSON', () => {
  assertThrows(() => parseHar(''), 'empty');
  assertThrows(() => parseHar('{not valid json'), 'Invalid JSON');
  assertThrows(() => parseHar('{"hello":"world"}'), 'Missing top-level "log"');
  assertThrows(() => parseHar('{"log":{}}'), 'Missing "log.entries"');
});

test('normalizeTimings handles HAR 1.2 nested ssl inside connect and negative values', () => {
  const t = normalizeTimings({ blocked: 5, dns: -1, connect: 50, ssl: 30, send: 2, wait: 100, receive: 13 }, 170);
  assertEqual(t.dns, 0, 'negative dns becomes 0');
  assertEqual(t.connect, 20, 'connect minus nested ssl');
  assertEqual(t.ssl, 30, 'ssl preserved');
  assertEqual(t.total, 170, 'total matches sum');
});

test('parseHar accurately parses Checkout sample trace metrics and types', () => {
  const parsed = parseHar(SAMPLE_TRACES.checkoutOutage.har, 'checkout.har');
  assertEqual(parsed.meta.entryCount, 10, 'entry count');
  assertEqual(parsed.meta.errorCount, 2, '502 + 429 errors');
  assertEqual(parsed.meta.domainCount, 5, '5 distinct domains');
  assertEqual(parsed.entries[0].resourceType, 'doc');
  assertEqual(parsed.entries[1].resourceType, 'script');
  assertEqual(parsed.entries[2].resourceType, 'style');
  assertEqual(parsed.entries[3].resourceType, 'xhr');
  assertEqual(parsed.entries[9].resourceType, 'image');
  assert(parsed.entries[9].startMs > 3000, 'relative timeline offset calculated');
  assertEqual(formatBytes(1536), '1.5 KB');
  assertEqual(formatDuration(1850), '1.85 s');
});

/* 3. Privacy Scanner Tests */
test('scanHar detects all expected sensitive categories in Checkout sample', () => {
  const parsed = parseHar(SAMPLE_TRACES.checkoutOutage.har, 'checkout.har');
  const report = scanHar(parsed, DEFAULT_SCAN_CONFIG);

  assert(report.totalFindings >= 25, `expected >= 25 findings, got ${report.totalFindings}`);
  assert(report.byCategory.auth_header > 0, 'detects auth headers');
  assert(report.byCategory.cookie > 0, 'detects cookies');
  assert(report.byCategory.jwt > 0, 'detects JWTs');
  assert(report.byCategory.api_key > 0, 'detects AWS/Stripe API keys');
  assert(report.byCategory.credential_field > 0, 'detects password/refresh_token/api_key fields');
  assert(report.byCategory.email > 0, 'detects emails');
  assert(report.byCategory.ip_address > 0, 'detects IPs');
  assertEqual(report.customPatternErrors.length, 0, 'no regex errors by default');
});

test('scanHar handles invalid custom regex gracefully without throwing', () => {
  const parsed = parseHar(SAMPLE_TRACES.checkoutOutage.har, 'checkout.har');
  const report = scanHar(parsed, {
    ...DEFAULT_SCAN_CONFIG,
    customPatterns: ['[unclosed-regex', 'SKU-[0-9]+'],
  });
  assertEqual(report.customPatternErrors.length, 1, 'reports 1 invalid regex');
  assert(report.byCategory.custom > 0, 'valid regex still executes');
});

/* 4. Sanitizer Tests */
test('sanitizeHar is strictly immutable and leaves zero known secrets in Checkout sample', () => {
  const raw = SAMPLE_TRACES.checkoutOutage.har;
  const originalSnapshot = JSON.stringify(raw);

  const result = sanitizeHar(raw, {
    mode: 'pseudonymize',
    salt: 'fixed-test-salt',
  });

  // Original must not be mutated
  assertEqual(JSON.stringify(raw), originalSnapshot, 'original HAR must stay immutable');
  assert(result.totalChanges >= 25, `expected >= 25 redactions, got ${result.totalChanges}`);

  const cleanJson = JSON.stringify(result.sanitizedHar);

  const forbiddenSecrets = [
    'Sup3rSecret!Password2026',
    'sess_9f83a71c44b2e80d91a3',
    'sess_77c4e12f08a9d22b65e1',
    'csrf_live_49a0bc12e8f77d10',
    'rt_9918273645abcdef123456',
    'nv_query_secret_98412',
    'AKIAIOSFODNN7EXAMPLE',
    'sk_test_51N9x8K2FakeStripeKey9910283746',
    'tel_tok_abc123998',
    'jordan.chen@example.test',
    '203.0.113.45',
    '192.0.2.88',
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  ];

  for (const secret of forbiddenSecrets) {
    assert(!cleanJson.includes(secret), `Sanitized HAR leaked secret: ${secret}`);
  }

  // Verify Set-Cookie security attributes preserved
  const loginSetCookie = result.sanitizedHar.log.entries[3].response.headers.find(
    (h) => h.name.toLowerCase() === 'set-cookie'
  );
  assert(loginSetCookie.value.includes('HttpOnly'), 'HttpOnly attribute preserved');
  assert(loginSetCookie.value.includes('SameSite=Lax'), 'SameSite attribute preserved');
  assert(loginSetCookie.value.includes('nv_session=[COOKIE:'), 'Cookie name preserved with pseudonymized value');

  // Verify deterministic correlation: same Authorization Bearer token across entries 4 and 5 gets same pseudonym
  const auth4 = result.sanitizedHar.log.entries[4].request.headers.find((h) => h.name === 'Authorization').value;
  const auth5 = result.sanitizedHar.log.entries[5].request.headers.find((h) => h.name === 'Authorization').value;
  assert(auth4.startsWith('Bearer [AUTH_HEADER:'), 'Bearer scheme preserved');
  assertEqual(auth4, auth5, 'identical tokens pseudonymize identically for session tracing');
});

test('sanitizeHar leaves zero secrets in OAuth/GraphQL sample including redirectURL and form params', () => {
  const result = sanitizeHar(SAMPLE_TRACES.oauthGraphql.har, {
    mode: 'mask',
  });
  const cleanJson = JSON.stringify(result.sanitizedHar);

  const forbidden = [
    'st_882910cc3a',
    'cs_secret_987654321',
    'rf_00912834abcd',
    'ghp_ExampleFakeToken9876543210abcdef',
    'sam.rivera@example.test',
    '198.51.100.200',
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  ];
  for (const s of forbidden) {
    assert(!cleanJson.includes(s), `OAuth sanitized HAR leaked: ${s}`);
  }
  assert(cleanJson.includes('[REDACTED:'), 'mask mode uses [REDACTED:...] placeholders');
});

test('sanitizeHar strip mode removes auth/cookie headers and clears cookie arrays', () => {
  const result = sanitizeHar(SAMPLE_TRACES.checkoutOutage.har, { mode: 'strip' });
  const profileEntry = result.sanitizedHar.log.entries[4];
  const hasAuth = profileEntry.request.headers.some((h) => h.name.toLowerCase() === 'authorization');
  const hasCookie = profileEntry.request.headers.some((h) => h.name.toLowerCase() === 'cookie');
  assert(!hasAuth, 'Authorization header stripped');
  assert(!hasCookie, 'Cookie header stripped');
  assertEqual(profileEntry.request.cookies.length, 0, 'request cookies array emptied');
});

test('sanitizeHar supports stripBinaryBodies, stripAllResponseBodies, and custom rules', () => {
  const binRes = sanitizeHar(SAMPLE_TRACES.checkoutOutage.har, {
    mode: 'mask',
    stripBinaryBodies: true,
    customHeaders: ['Idempotency-Key'],
    customPatterns: ['ord_[0-9]+'],
  });

  const imgEntry = binRes.sanitizedHar.log.entries[9];
  assertEqual(imgEntry.response.content.text, '[STRIPPED_BINARY_BODY]', 'binary base64 stripped');
  const chargeEntry = binRes.sanitizedHar.log.entries[6];
  const idem = chargeEntry.request.headers.find((h) => h.name === 'Idempotency-Key');
  assertEqual(idem.value, '[REDACTED:CUSTOM]', 'custom header redacted');
  assert(!chargeEntry.request.postData.text.includes('ord_55219'), 'custom regex redacted order ID');

  const allRes = sanitizeHar(SAMPLE_TRACES.checkoutOutage.har, {
    mode: 'mask',
    stripAllResponseBodies: true,
  });
  assertEqual(
    allRes.sanitizedHar.log.entries[0].response.content.text,
    '[STRIPPED_RESPONSE_BODY]',
    'all response bodies stripped'
  );
});

/* 5. Diagnostics Tests */
test('analyzeDiagnostics detects errors, slow TTFB, uncompressed JSON, and missing cache headers', () => {
  const parsed = parseHar(SAMPLE_TRACES.checkoutOutage.har, 'checkout.har');
  const diag = analyzeDiagnostics(parsed);

  assert(diag.score < 85 && diag.score >= 0, `unexpected health score: ${diag.score}`);
  assert(diag.counts.errors >= 2, 'flags 502 and very slow TTFB as errors');
  assert(diag.issues.some((i) => i.category === 'Server Error'), 'detects 502');
  assert(diag.issues.some((i) => i.category === 'Client Error'), 'detects 429');
  assert(diag.issues.some((i) => i.category === 'Latency'), 'detects slow TTFB');
  assert(diag.issues.some((i) => i.category === 'Compression'), 'detects uncompressed large JSON');
  assert(diag.issues.some((i) => i.category === 'Caching'), 'detects missing Cache-Control on bundle.js');
  assertEqual(diag.domains.length, 5, 'domain breakdown count');
});

test('analyzeDiagnostics flags aborted status 0 and 302 redirects in OAuth sample', () => {
  const parsed = parseHar(SAMPLE_TRACES.oauthGraphql.har, 'oauth.har');
  const diag = analyzeDiagnostics(parsed);
  assert(diag.issues.some((i) => i.category === 'Network Error'), 'flags status 0');
  assert(diag.issues.some((i) => i.category === 'Redirect'), 'flags 302 redirect');
});

/* 6. Exporter Tests */
test('toCurlCommand escapes single quotes and omits HTTP/2 pseudo-headers', () => {
  assertEqual(shellQuote("it's ok"), "'it'\\''s ok'");
  const curl = toCurlCommand({
    request: {
      method: 'POST',
      url: "https://api.example.test/v1/items?q=o'connor",
      headers: [
        { name: ':method', value: 'POST' },
        { name: 'Host', value: 'api.example.test' },
        { name: 'Content-Type', value: 'application/json' },
        { name: 'X-Custom', value: "a'b" },
      ],
      postData: {
        mimeType: 'application/json',
        text: '{"note":"don\'t panic"}',
      },
    },
  });

  assert(curl.includes('curl -X POST'), 'method present');
  assert(!curl.includes(':method'), 'pseudo-header excluded');
  assert(!curl.includes('Host:'), 'host header excluded');
  assert(curl.includes("'X-Custom: a'\\''b'"), 'header escaped cleanly');
  assert(curl.includes("--data-raw '{\"note\":\"don'\\''t panic\"}'"), 'body escaped cleanly');
});

test('toMarkdownReport generates safe incident summary without leaked tokens', () => {
  const parsedOrig = parseHar(SAMPLE_TRACES.checkoutOutage.har, 'checkout.har');
  const scan = scanHar(parsedOrig);
  const san = sanitizeHar(parsedOrig.raw, { mode: 'pseudonymize', salt: 'md-salt' });
  const parsedSan = parseHar(san.sanitizedHar, 'checkout.har');
  const diag = analyzeDiagnostics(parsedOrig);

  const md = toMarkdownReport(parsedSan, scan, diag, {
    mode: 'pseudonymize',
    totalChanges: san.totalChanges,
    modifiedEntries: san.modifiedEntries,
  });

  assert(md.includes('# HTTP Trace Incident Report — checkout.har'), 'report header');
  assert(md.includes('## Failing Requests'), 'failing table');
  assert(md.includes('502 Bad Gateway'), 'includes 502 error');
  assert(!md.includes('nv_query_secret_98412'), 'no leaked query API key');
  assert(!md.includes('Sup3rSecret!Password2026'), 'no leaked password');
});

export async function runAllTests() {
  const results = [];
  for (const t of tests) {
    const start = performance.now();
    try {
      await t.fn();
      results.push({ name: t.name, passed: true, durationMs: +(performance.now() - start).toFixed(2) });
    } catch (err) {
      results.push({
        name: t.name,
        passed: false,
        error: err?.stack || err?.message || String(err),
        durationMs: +(performance.now() - start).toFixed(2),
      });
    }
  }
  const passed = results.filter((r) => r.passed).length;
  return {
    total: results.length,
    passed,
    failed: results.length - passed,
    results,
  };
}
