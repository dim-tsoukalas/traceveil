/**
 * HAR 1.2 Parser, Validator & Timeline Normalizer.
 * Handles Chrome, Firefox, Safari, Charles, and Proxyman HAR exports safely.
 */

const RESOURCE_TYPES = {
  xhr: 'XHR / API',
  doc: 'Document',
  script: 'Script',
  style: 'Stylesheet',
  image: 'Image',
  font: 'Font',
  media: 'Media',
  other: 'Other',
};

export { RESOURCE_TYPES };

/**
 * Safely parse a URL string into host, path, query, and display name.
 * @param {string} rawUrl
 */
export function parseUrlSafe(rawUrl) {
  const fallback = {
    href: rawUrl || '',
    protocol: '',
    host: '(unknown)',
    pathname: rawUrl || '/',
    search: '',
    shortName: rawUrl || '(empty)',
  };
  if (!rawUrl || typeof rawUrl !== 'string') return fallback;
  try {
    const u = new URL(rawUrl);
    const segments = u.pathname.split('/').filter(Boolean);
    const lastSeg = segments.length > 0 ? segments[segments.length - 1] : '/';
    const shortName = u.search ? `${lastSeg}${u.search}` : lastSeg;
    return {
      href: u.href,
      protocol: u.protocol,
      host: u.host || '(local)',
      pathname: u.pathname || '/',
      search: u.search || '',
      shortName: shortName.length > 80 ? `${shortName.slice(0, 77)}...` : shortName,
    };
  } catch {
    return fallback;
  }
}

/**
 * Classify a HAR entry into a resource type bucket using MIME type, headers, and URL extension.
 * @param {object} entry
 * @returns {keyof typeof RESOURCE_TYPES}
 */
export function classifyResource(entry) {
  const mime = (entry?.response?.content?.mimeType || '').toLowerCase().split(';')[0].trim();
  const resType = (entry?._resourceType || '').toLowerCase();
  const url = (entry?.request?.url || '').toLowerCase().split('?')[0];

  if (resType === 'xhr' || resType === 'fetch') return 'xhr';
  if (resType === 'document') return 'doc';
  if (resType === 'stylesheet') return 'style';
  if (resType === 'script') return 'script';
  if (resType === 'image') return 'image';
  if (resType === 'font') return 'font';
  if (resType === 'media') return 'media';

  if (mime.includes('json') || mime.includes('graphql') || mime.includes('xml') && !mime.includes('html') && !mime.includes('svg')) {
    return 'xhr';
  }
  if (mime.includes('text/html') || mime.includes('application/xhtml')) return 'doc';
  if (mime.includes('javascript') || mime.includes('ecmascript') || url.endsWith('.js') || url.endsWith('.mjs')) return 'script';
  if (mime.includes('text/css') || url.endsWith('.css')) return 'style';
  if (mime.startsWith('image/') || /\.(png|jpe?g|gif|webp|svg|ico|avif)$/.test(url)) return 'image';
  if (mime.startsWith('font/') || mime.includes('woff') || /\.(woff2?|ttf|otf|eot)$/.test(url)) return 'font';
  if (mime.startsWith('audio/') || mime.startsWith('video/') || /\.(mp4|webm|mp3|ogg|m4a)$/.test(url)) return 'media';

  const method = (entry?.request?.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') return 'xhr';
  if (url.includes('/api/') || url.includes('/graphql')) return 'xhr';

  return 'other';
}

/**
 * Extract positive timing phases in ms according to HAR 1.2 specification.
 * Note: In HAR 1.2, `ssl` time is included in `connect` when both are positive.
 * @param {object} rawTimings
 * @param {number} fallbackTotal
 */
export function normalizeTimings(rawTimings, fallbackTotal = 0) {
  const num = (v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : 0);
  const t = rawTimings || {};

  const blocked = num(t.blocked);
  const dns = num(t.dns);
  const rawConnect = num(t.connect);
  const ssl = num(t.ssl);
  // HAR 1.2: ssl is nested inside connect when both are recorded
  const connect = ssl > 0 && rawConnect >= ssl ? rawConnect - ssl : rawConnect;
  const send = num(t.send);
  const wait = num(t.wait);
  const receive = num(t.receive);

  const sum = blocked + dns + connect + ssl + send + wait + receive;
  const total = typeof fallbackTotal === 'number' && Number.isFinite(fallbackTotal) && fallbackTotal > 0
    ? Math.max(fallbackTotal, sum)
    : sum;

  return {
    blocked,
    dns,
    connect,
    ssl,
    send,
    wait,
    receive,
    total,
  };
}

/**
 * Determine transferred and decoded body sizes cleanly from a HAR entry.
 * @param {object} entry
 */
export function computeSizes(entry) {
  const res = entry?.response || {};
  const content = res.content || {};

  let contentSize = typeof content.size === 'number' && content.size >= 0 ? content.size : 0;
  if (contentSize === 0 && typeof content.text === 'string' && content.text.length > 0) {
    contentSize = content.encoding === 'base64'
      ? Math.floor((content.text.length * 3) / 4)
      : new TextEncoder().encode(content.text).length;
  }

  let transferSize = 0;
  if (typeof res._transferSize === 'number' && res._transferSize >= 0) {
    transferSize = res._transferSize;
  } else {
    const bodyBytes = typeof res.bodySize === 'number' && res.bodySize >= 0 ? res.bodySize : contentSize;
    const headerBytes = typeof res.headersSize === 'number' && res.headersSize >= 0 ? res.headersSize : 0;
    transferSize = bodyBytes + headerBytes;
  }

  return {
    transferSize,
    contentSize,
  };
}

/**
 * Parse and validate a HAR 1.2 JSON string or object.
 * Returns normalized metadata, entries with timeline offsets, and summary stats.
 * @param {string | object} input
 * @param {string} [sourceName]
 */
export function parseHar(input, sourceName = 'trace.har') {
  let raw;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) {
      throw new Error('Input is empty. Provide a valid HAR JSON file.');
    }
    try {
      raw = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON: ${err.message}`);
    }
  } else if (input && typeof input === 'object') {
    raw = input;
  } else {
    throw new Error('HAR input must be a JSON string or parsed object.');
  }

  if (!raw || typeof raw !== 'object' || !raw.log || typeof raw.log !== 'object') {
    throw new Error('Missing top-level "log" object. Expected HAR 1.2 format.');
  }
  if (!Array.isArray(raw.log.entries)) {
    throw new Error('Missing "log.entries" array. Expected HAR 1.2 format.');
  }

  const rawEntries = raw.log.entries;
  const parsedTimestamps = rawEntries.map((e) => {
    const ms = Date.parse(e?.startedDateTime);
    return Number.isFinite(ms) ? ms : null;
  });

  const validTimestamps = parsedTimestamps.filter((ms) => ms !== null);
  const originMs = validTimestamps.length > 0 ? Math.min(...validTimestamps) : 0;

  let maxEndMs = 0;
  let totalTransferBytes = 0;
  let totalContentBytes = 0;
  let errorCount = 0;
  const domains = new Set();

  const entries = rawEntries.map((rawEntry, index) => {
    const req = rawEntry?.request || {};
    const res = rawEntry?.response || {};
    const urlInfo = parseUrlSafe(req.url || '');
    const timings = normalizeTimings(rawEntry?.timings, rawEntry?.time);
    const sizes = computeSizes(rawEntry);
    const startMs = parsedTimestamps[index] !== null ? parsedTimestamps[index] - originMs : 0;
    const endMs = startMs + timings.total;

    if (endMs > maxEndMs) maxEndMs = endMs;
    totalTransferBytes += sizes.transferSize;
    totalContentBytes += sizes.contentSize;

    const status = typeof res.status === 'number' ? res.status : 0;
    if (status >= 400 || status === 0) errorCount++;
    if (urlInfo.host && urlInfo.host !== '(unknown)') domains.add(urlInfo.host);

    const resourceType = classifyResource(rawEntry);
    const mimeType = (res.content?.mimeType || '').split(';')[0].trim() || 'unknown';

    return {
      index,
      id: `req-${index + 1}`,
      raw: rawEntry,
      startedDateTime: rawEntry?.startedDateTime || '',
      startMs,
      endMs,
      durationMs: timings.total,
      timings,
      method: (req.method || 'GET').toUpperCase(),
      url: req.url || '',
      urlInfo,
      status,
      statusText: res.statusText || '',
      httpVersion: res.httpVersion || req.httpVersion || '',
      mimeType,
      resourceType,
      transferSize: sizes.transferSize,
      contentSize: sizes.contentSize,
      serverIPAddress: rawEntry?.serverIPAddress || '',
      pageref: rawEntry?.pageref || '',
      requestHeaders: Array.isArray(req.headers) ? req.headers : [],
      responseHeaders: Array.isArray(res.headers) ? res.headers : [],
      queryString: Array.isArray(req.queryString) ? req.queryString : [],
      requestCookies: Array.isArray(req.cookies) ? req.cookies : [],
      responseCookies: Array.isArray(res.cookies) ? res.cookies : [],
      postData: req.postData || null,
      responseContent: res.content || null,
      redirectURL: res.redirectURL || '',
    };
  });

  const creatorName = raw.log.creator
    ? `${raw.log.creator.name || 'Unknown'} ${raw.log.creator.version || ''}`.trim()
    : 'Unknown creator';

  return {
    sourceName,
    raw,
    meta: {
      version: raw.log.version || '1.2',
      creator: creatorName,
      browser: raw.log.browser
        ? `${raw.log.browser.name || ''} ${raw.log.browser.version || ''}`.trim()
        : '',
      pages: Array.isArray(raw.log.pages) ? raw.log.pages : [],
      entryCount: entries.length,
      totalDurationMs: maxEndMs,
      totalTransferBytes,
      totalContentBytes,
      errorCount,
      domainCount: domains.size,
      domains: Array.from(domains).sort(),
      startedAt: validTimestamps.length > 0 ? new Date(originMs).toISOString() : '',
    },
    entries,
  };
}

/**
 * Format byte sizes into human-readable units.
 * @param {number} bytes
 */
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Format duration in milliseconds cleanly.
 * @param {number} ms
 */
export function formatDuration(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '0 ms';
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
