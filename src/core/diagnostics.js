/**
 * Performance & Reliability Diagnostics Engine for HAR 1.2 traces.
 * Identifies HTTP failures, slow TTFB, uncompressed text responses,
 * large payloads, redirect overhead, and missing static caching headers.
 */

import { formatBytes, formatDuration } from './har-parser.js';

function getHeaderValue(headers, name) {
  const target = name.toLowerCase();
  const found = (headers || []).find((h) => String(h?.name || '').toLowerCase() === target);
  return found ? String(found.value || '') : '';
}

function isCompressibleMime(mime) {
  const m = (mime || '').toLowerCase();
  return (
    m.includes('json') ||
    m.includes('javascript') ||
    m.includes('text/') ||
    m.includes('xml') ||
    m.includes('svg') ||
    m.includes('graphql')
  );
}

/**
 * Analyze a parsed HAR document and return diagnostics, domain stats, and top offenders.
 * @param {object} parsedHar
 */
export function analyzeDiagnostics(parsedHar) {
  const issues = [];
  const domainMap = new Map();

  let serverErrors = 0;
  let clientErrors = 0;
  let abortedCount = 0;
  let slowCount = 0;
  let redirectCount = 0;
  let uncompressedCount = 0;

  for (const entry of parsedHar.entries) {
    const host = entry.urlInfo.host || '(unknown)';
    if (!domainMap.has(host)) {
      domainMap.set(host, {
        host,
        requests: 0,
        errors: 0,
        transferBytes: 0,
        totalDurationMs: 0,
        maxDurationMs: 0,
      });
    }
    const d = domainMap.get(host);
    d.requests++;
    d.transferBytes += entry.transferSize;
    d.totalDurationMs += entry.durationMs;
    if (entry.durationMs > d.maxDurationMs) d.maxDurationMs = entry.durationMs;

    // 1. Status checks
    if (entry.status === 0) {
      abortedCount++;
      d.errors++;
      issues.push({
        id: `aborted-${entry.index}`,
        severity: 'error',
        category: 'Network Error',
        entryIndex: entry.index,
        title: `Aborted / Failed request (${entry.method} ${entry.urlInfo.shortName})`,
        detail: 'Status 0 indicates a cancelled request, DNS/TLS failure, CORS block, or timeout.',
      });
    } else if (entry.status >= 500) {
      serverErrors++;
      d.errors++;
      issues.push({
        id: `5xx-${entry.index}`,
        severity: 'error',
        category: 'Server Error',
        entryIndex: entry.index,
        title: `HTTP ${entry.status} ${entry.statusText || 'Server Error'} on ${entry.method} ${entry.urlInfo.shortName}`,
        detail: `Server failed after ${formatDuration(entry.durationMs)} (TTFB ${formatDuration(entry.timings.wait)}).`,
      });
    } else if (entry.status >= 400) {
      clientErrors++;
      d.errors++;
      issues.push({
        id: `4xx-${entry.index}`,
        severity: 'warning',
        category: 'Client Error',
        entryIndex: entry.index,
        title: `HTTP ${entry.status} ${entry.statusText || 'Client Error'} on ${entry.method} ${entry.urlInfo.shortName}`,
        detail: `Client or authorization error returned in ${formatDuration(entry.durationMs)}.`,
      });
    } else if (entry.status >= 300 && entry.status < 400 && entry.status !== 304) {
      redirectCount++;
      issues.push({
        id: `redirect-${entry.index}`,
        severity: 'info',
        category: 'Redirect',
        entryIndex: entry.index,
        title: `HTTP ${entry.status} redirect on ${entry.urlInfo.shortName}`,
        detail: `Added ${formatDuration(entry.durationMs)} round-trip before reaching final destination.`,
      });
    }

    // 2. Slow TTFB (Wait)
    if (entry.timings.wait >= 1000) {
      slowCount++;
      issues.push({
        id: `ttfb-high-${entry.index}`,
        severity: 'error',
        category: 'Latency',
        entryIndex: entry.index,
        title: `Very slow TTFB (${formatDuration(entry.timings.wait)}) on ${entry.urlInfo.shortName}`,
        detail: `Server processing took ${formatDuration(entry.timings.wait)} of ${formatDuration(entry.durationMs)} total.`,
      });
    } else if (entry.timings.wait >= 450) {
      slowCount++;
      issues.push({
        id: `ttfb-med-${entry.index}`,
        severity: 'warning',
        category: 'Latency',
        entryIndex: entry.index,
        title: `Elevated TTFB (${formatDuration(entry.timings.wait)}) on ${entry.urlInfo.shortName}`,
        detail: `Backend wait exceeded 450 ms threshold.`,
      });
    }

    // 3. Large payload
    if (entry.contentSize >= 500 * 1024) {
      issues.push({
        id: `size-${entry.index}`,
        severity: 'warning',
        category: 'Payload Size',
        entryIndex: entry.index,
        title: `Large response (${formatBytes(entry.contentSize)}) on ${entry.urlInfo.shortName}`,
        detail: `Decoded payload exceeds 500 KB (transferred ${formatBytes(entry.transferSize)}).`,
      });
    }

    // 4. Uncompressed text payload > 15 KB
    if (entry.status >= 200 && entry.status < 300 && entry.contentSize >= 15 * 1024 && isCompressibleMime(entry.mimeType)) {
      const enc = getHeaderValue(entry.responseHeaders, 'content-encoding').toLowerCase();
      if (!enc || enc === 'identity') {
        uncompressedCount++;
        issues.push({
          id: `compress-${entry.index}`,
          severity: 'warning',
          category: 'Compression',
          entryIndex: entry.index,
          title: `Uncompressed ${entry.mimeType} (${formatBytes(entry.contentSize)}) on ${entry.urlInfo.shortName}`,
          detail: 'No Content-Encoding (gzip/br/zstd) header detected on a text payload over 15 KB.',
        });
      }
    }

    // 5. Missing cache headers on static assets
    if (
      entry.status === 200 &&
      (entry.resourceType === 'script' || entry.resourceType === 'style' || entry.resourceType === 'image' || entry.resourceType === 'font')
    ) {
      const cc = getHeaderValue(entry.responseHeaders, 'cache-control');
      const etag = getHeaderValue(entry.responseHeaders, 'etag');
      if (!cc && !etag) {
        issues.push({
          id: `cache-${entry.index}`,
          severity: 'info',
          category: 'Caching',
          entryIndex: entry.index,
          title: `Missing Cache-Control/ETag on ${entry.urlInfo.shortName}`,
          detail: 'Static asset lacks caching directives, causing redundant fetches.',
        });
      }
    }
  }

  // Sort issues by severity (error > warning > info)
  const rank = { error: 0, warning: 1, info: 2 };
  issues.sort((a, b) => rank[a.severity] - rank[b.severity]);

  // Compute health score (0-100)
  let score = 100;
  score -= serverErrors * 16;
  score -= abortedCount * 16;
  score -= clientErrors * 8;
  score -= slowCount * 6;
  score -= uncompressedCount * 4;
  score -= Math.min(redirectCount * 2, 10);
  score = Math.max(0, Math.min(100, Math.round(score)));

  const slowestEntries = [...parsedHar.entries]
    .sort((a, b) => b.durationMs - a.durationMs)
    .slice(0, 5);

  const largestEntries = [...parsedHar.entries]
    .sort((a, b) => b.contentSize - a.contentSize)
    .slice(0, 5);

  const domains = Array.from(domainMap.values()).sort((a, b) => b.transferBytes - a.transferBytes);

  return {
    score,
    counts: {
      errors: issues.filter((i) => i.severity === 'error').length,
      warnings: issues.filter((i) => i.severity === 'warning').length,
      infos: issues.filter((i) => i.severity === 'info').length,
    },
    issues,
    slowestEntries,
    largestEntries,
    domains,
  };
}
