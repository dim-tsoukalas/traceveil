/**
 * Exporters for TraceVeil:
 *  - POSIX shell-safe cURL command generator (raw or sanitized)
 *  - GitHub/Jira Markdown Incident Report generator
 *  - Browser local file download helper
 */

import { formatBytes, formatDuration } from './har-parser.js';
import { FINDING_CATEGORIES } from './scanner.js';

const SKIP_CURL_HEADERS = new Set([
  'content-length',
  'host',
  'connection',
  'accept-encoding',
  'transfer-encoding',
]);

/**
 * Safely quote a string for POSIX sh/bash single-quoted arguments.
 * @param {string} str
 */
export function shellQuote(str) {
  return `'${String(str).replace(/'/g, `'\\''`)}'`;
}

/**
 * Build a reproducible cURL command from a raw HAR entry (original or sanitized).
 * @param {object} rawEntry
 * @returns {string}
 */
export function toCurlCommand(rawEntry) {
  const req = rawEntry?.request || {};
  const method = (req.method || 'GET').toUpperCase();
  const url = req.url || '';

  const parts = [`curl -X ${method} ${shellQuote(url)}`];

  const headers = Array.isArray(req.headers) ? req.headers : [];
  for (const h of headers) {
    const name = String(h?.name || '').trim();
    if (!name || name.startsWith(':')) continue; // Skip HTTP/2 pseudo-headers
    if (SKIP_CURL_HEADERS.has(name.toLowerCase())) continue;
    const val = String(h?.value ?? '');
    parts.push(`  -H ${shellQuote(`${name}: ${val}`)}`);
  }

  if (req.postData) {
    if (typeof req.postData.text === 'string' && req.postData.text.length > 0) {
      parts.push(`  --data-raw ${shellQuote(req.postData.text)}`);
    } else if (Array.isArray(req.postData.params) && req.postData.params.length > 0) {
      const encoded = req.postData.params
        .map((p) => `${encodeURIComponent(p.name || '')}=${encodeURIComponent(p.value || '')}`)
        .join('&');
      parts.push(`  --data-raw ${shellQuote(encoded)}`);
    }
  }

  parts.push('  --compressed');
  return parts.join(' \\\n');
}

/**
 * Generate a clean, shareable Markdown incident summary report.
 * Always operates on the sanitized HAR representation when provided so secrets are not leaked.
 * @param {object} parsedHar - Normalized parsed HAR (typically parsed from sanitizedHar)
 * @param {object} scanReport - Privacy scan report of original HAR
 * @param {object} diagReport - Diagnostics report
 * @param {object} [sanitizeMeta] - Optional sanitization summary
 */
export function toMarkdownReport(parsedHar, scanReport, diagReport, sanitizeMeta = null) {
  const lines = [];
  const meta = parsedHar.meta;

  lines.push(`# HTTP Trace Incident Report — ${parsedHar.sourceName}`);
  lines.push('');
  lines.push(`Generated locally by **TraceVeil** (zero data uploaded).`);
  lines.push('');
  lines.push('## Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| :--- | :--- |');
  lines.push(`| Requests | ${meta.entryCount} |`);
  lines.push(`| Failed / 4xx-5xx | ${meta.errorCount} |`);
  lines.push(`| Total Timeline | ${formatDuration(meta.totalDurationMs)} |`);
  lines.push(`| Transferred / Decoded | ${formatBytes(meta.totalTransferBytes)} / ${formatBytes(meta.totalContentBytes)} |`);
  lines.push(`| Unique Domains | ${meta.domainCount} |`);
  lines.push(`| Health Score | ${diagReport.score} / 100 |`);
  if (sanitizeMeta) {
    lines.push(`| Privacy Redaction | Mode: \`${sanitizeMeta.mode}\` — ${sanitizeMeta.totalChanges} field(s) redacted across ${sanitizeMeta.modifiedEntries} request(s) |`);
  }
  lines.push('');

  if (scanReport && scanReport.totalFindings > 0) {
    lines.push('## Privacy Audit (Detected Before Sanitization)');
    lines.push('');
    lines.push(`Detected **${scanReport.totalFindings}** sensitive item(s) across **${scanReport.affectedEntries}** request(s):`);
    lines.push('');
    for (const [cat, count] of Object.entries(scanReport.byCategory)) {
      if (count > 0) {
        const label = FINDING_CATEGORIES[cat]?.label || cat;
        lines.push(`- **${label}**: ${count}`);
      }
    }
    lines.push('');
  }

  const failing = parsedHar.entries.filter((e) => e.status === 0 || e.status >= 400);
  if (failing.length > 0) {
    lines.push('## Failing Requests');
    lines.push('');
    lines.push('| # | Method | Status | Duration | URL |');
    lines.push('| ---: | :--- | :--- | ---: | :--- |');
    for (const e of failing) {
      const safeUrl = e.url.replace(/\|/g, '\\|');
      lines.push(`| ${e.index + 1} | ${e.method} | ${e.status} ${e.statusText} | ${formatDuration(e.durationMs)} | \`${safeUrl}\` |`);
    }
    lines.push('');
  }

  if (diagReport.issues.length > 0) {
    lines.push('## Key Diagnostics');
    lines.push('');
    for (const issue of diagReport.issues.slice(0, 12)) {
      const badge = issue.severity === 'error' ? '[ERROR]' : issue.severity === 'warning' ? '[WARN]' : '[INFO]';
      lines.push(`- **${badge} ${issue.category}**: ${issue.title} — ${issue.detail}`);
    }
    lines.push('');
  }

  if (diagReport.slowestEntries.length > 0) {
    lines.push('## Slowest Requests');
    lines.push('');
    lines.push('| # | Method | Status | Total | TTFB (Wait) | Endpoint |');
    lines.push('| ---: | :--- | :--- | ---: | ---: | :--- |');
    for (const e of diagReport.slowestEntries) {
      const endpoint = `${e.urlInfo.host}${e.urlInfo.pathname}`.replace(/\|/g, '\\|');
      lines.push(`| ${e.index + 1} | ${e.method} | ${e.status} | ${formatDuration(e.durationMs)} | ${formatDuration(e.timings.wait)} | \`${endpoint}\` |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Trigger a client-side file download with zero server interaction.
 */
export function triggerDownload(filename, content, mimeType = 'application/json') {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
