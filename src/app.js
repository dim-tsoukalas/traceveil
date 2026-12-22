/**
 * TraceVeil Application Controller
 * Connects HAR parsing, privacy scanning, immutable sanitization,
 * diagnostics, and exporters to a responsive client-side interface.
 */

import { parseHar, formatBytes, formatDuration, RESOURCE_TYPES } from './core/har-parser.js';
import { FINDING_CATEGORIES, DEFAULT_SCAN_CONFIG, scanHar } from './core/scanner.js';
import { DEFAULT_SANITIZE_OPTIONS, sanitizeHar } from './core/sanitizer.js';
import { analyzeDiagnostics } from './core/diagnostics.js';
import { toCurlCommand, toMarkdownReport, triggerDownload } from './core/exporter.js';
import { generateSalt } from './core/hash.js';
import { SAMPLE_TRACES } from './data/samples.js';

const state = {
  activeView: 'waterfall',      // 'waterfall' | 'privacy' | 'diagnostics'
  dataMode: 'original',         // 'original' | 'sanitized'
  selectedEntryIndex: null,
  inspectorTab: 'headers',      // 'headers' | 'payload' | 'cookies' | 'timings' | 'privacy'
  privacyTab: 'diff',           // 'diff' | 'findings'

  // Filters
  searchQuery: '',
  statusFilter: 'all',
  typeFilter: 'all',
  sortBy: 'timeline',

  // Loaded data
  parsedOriginal: null,
  parsedSanitized: null,
  scanReport: null,
  sanitizeResult: null,
  diagReport: null,
  markdownReport: '',

  // Sanitization configuration
  sanitizeOptions: {
    ...DEFAULT_SANITIZE_OPTIONS,
    categories: { ...DEFAULT_SCAN_CONFIG.categories },
    salt: generateSalt(8),
    customHeaders: [],
    customPatterns: [],
  },
};

// DOM References
const el = {
  brandHomeBtn: document.getElementById('brand-home-btn'),
  activeFilePill: document.getElementById('active-file-pill'),
  activeFileName: document.getElementById('active-file-name'),
  loadNewBtn: document.getElementById('load-new-btn'),
  mainNav: document.getElementById('main-nav'),
  navCountWaterfall: document.getElementById('nav-count-waterfall'),
  navCountPrivacy: document.getElementById('nav-count-privacy'),
  navCountDiag: document.getElementById('nav-count-diag'),
  headerExportHarBtn: document.getElementById('header-export-har-btn'),
  themeToggleBtn: document.getElementById('theme-toggle-btn'),

  viewLanding: document.getElementById('view-landing'),
  viewWorkspace: document.getElementById('view-workspace'),
  dropzone: document.getElementById('dropzone'),
  fileInput: document.getElementById('file-input'),
  browseFileBtn: document.getElementById('browse-file-btn'),
  togglePasteBtn: document.getElementById('toggle-paste-btn'),
  pastePanel: document.getElementById('paste-panel'),
  pasteTextarea: document.getElementById('paste-textarea'),
  parsePasteBtn: document.getElementById('parse-paste-btn'),
  cancelPasteBtn: document.getElementById('cancel-paste-btn'),
  landingError: document.getElementById('landing-error'),
  sampleCards: document.getElementById('sample-cards'),

  kpiRequests: document.getElementById('kpi-requests'),
  kpiDomains: document.getElementById('kpi-domains'),
  kpiErrors: document.getElementById('kpi-errors'),
  kpiDuration: document.getElementById('kpi-duration'),
  kpiCreator: document.getElementById('kpi-creator'),
  kpiTransfer: document.getElementById('kpi-transfer'),
  kpiDecoded: document.getElementById('kpi-decoded'),
  kpiSecrets: document.getElementById('kpi-secrets'),
  kpiSecretsSub: document.getElementById('kpi-secrets-sub'),
  kpiPrivacyCard: document.getElementById('kpi-privacy-card'),
  kpiHealth: document.getElementById('kpi-health'),
  kpiHealthCard: document.getElementById('kpi-health-card'),

  panelWaterfall: document.getElementById('panel-waterfall'),
  panelPrivacy: document.getElementById('panel-privacy'),
  panelDiagnostics: document.getElementById('panel-diagnostics'),

  searchInput: document.getElementById('search-input'),
  typeFilter: document.getElementById('type-filter'),
  sortSelect: document.getElementById('sort-select'),
  modeOriginalBtn: document.getElementById('mode-original-btn'),
  modeSanitizedBtn: document.getElementById('mode-sanitized-btn'),
  visibleCountLabel: document.getElementById('visible-count-label'),
  splitWorkspace: document.querySelector('.split-workspace'),
  waterfallTbody: document.getElementById('waterfall-tbody'),
  waterfallEmpty: document.getElementById('waterfall-empty'),
  resetFiltersBtn: document.getElementById('reset-filters-btn'),

  inspectorPane: document.getElementById('inspector-pane'),
  inspMethod: document.getElementById('insp-method'),
  inspStatus: document.getElementById('insp-status'),
  inspModePill: document.getElementById('insp-mode-pill'),
  inspUrl: document.getElementById('insp-url'),
  closeInspectorBtn: document.getElementById('close-inspector-btn'),
  copySafeCurlBtn: document.getElementById('copy-safe-curl-btn'),
  copyRawCurlBtn: document.getElementById('copy-raw-curl-btn'),
  inspPrivacyCount: document.getElementById('insp-privacy-count'),
  inspectorBody: document.getElementById('inspector-body'),

  sanitizeSummaryBadge: document.getElementById('sanitize-summary-badge'),
  saltConfigBlock: document.getElementById('salt-config-block'),
  saltInput: document.getElementById('salt-input'),
  regenSaltBtn: document.getElementById('regen-salt-btn'),
  categoryToggles: document.getElementById('category-toggles'),
  optStripBinary: document.getElementById('opt-strip-binary'),
  optStripAllBodies: document.getElementById('opt-strip-all-bodies'),
  customHeadersInput: document.getElementById('custom-headers-input'),
  customPatternsInput: document.getElementById('custom-patterns-input'),
  customPatternErrors: document.getElementById('custom-pattern-errors'),
  privacyDownloadHarBtn: document.getElementById('privacy-download-har-btn'),
  privacyCopyJsonBtn: document.getElementById('privacy-copy-json-btn'),
  privDiffCount: document.getElementById('priv-diff-count'),
  privFindingsCount: document.getElementById('priv-findings-count'),
  previewSanitizedWaterfallBtn: document.getElementById('preview-sanitized-waterfall-btn'),
  privacySeverityBar: document.getElementById('privacy-severity-bar'),
  privacyResultsBody: document.getElementById('privacy-results-body'),

  diagBadges: document.getElementById('diag-badges'),
  diagIssuesList: document.getElementById('diag-issues-list'),
  diagDomainsTbody: document.getElementById('diag-domains-tbody'),
  diagMarkdownPreview: document.getElementById('diag-markdown-preview'),
  copyMdBtn: document.getElementById('copy-md-btn'),
  downloadMdBtn: document.getElementById('download-md-btn'),

  toastContainer: document.getElementById('toast-container'),
};

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function truncateText(str, max = 180) {
  const s = String(str ?? '');
  if (s.length <= max) return s;
  return `${s.slice(0, max)}... (${s.length} chars)`;
}

function statusClass(status) {
  if (status === 0) return 'status-0';
  if (status >= 500) return 'status-5xx';
  if (status >= 400) return 'status-4xx';
  if (status >= 300) return 'status-3xx';
  return 'status-2xx';
}

function showToast(message, variant = 'success') {
  while (el.toastContainer.children.length >= 2) {
    el.toastContainer.firstElementChild.remove();
  }
  const node = document.createElement('div');
  node.className = `toast ${variant}`;
  node.textContent = message;
  node.style.cursor = 'pointer';
  node.title = 'Click to dismiss';
  node.addEventListener('click', () => node.remove());
  el.toastContainer.appendChild(node);
  setTimeout(() => {
    node.remove();
  }, 2600);
}

async function copyToClipboard(text, successMsg) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    showToast(successMsg, 'success');
  } catch {
    showToast('Clipboard copy blocked by browser settings.', 'error');
  }
}

/* Theme Handling */
function initTheme() {
  let saved = 'dark';
  try {
    saved = localStorage.getItem('traceveil_theme') || 'dark';
  } catch {
    // Ignore storage restriction
  }
  applyTheme(saved);
}

function applyTheme(theme) {
  const next = theme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  el.themeToggleBtn.textContent = next === 'dark' ? 'Light' : 'Dark';
  try {
    localStorage.setItem('traceveil_theme', next);
  } catch {
    // Ignore
  }
}

/* Data Loading & Recompute Pipeline */
function loadHarData(input, filename) {
  el.landingError.classList.add('hidden');
  try {
    const parsed = parseHar(input, filename);
    state.parsedOriginal = parsed;
    state.selectedEntryIndex = parsed.entries.length > 0 ? 0 : null;
    state.dataMode = 'original';
    state.searchQuery = '';
    state.statusFilter = 'all';
    state.typeFilter = 'all';
    state.sortBy = 'timeline';
    el.searchInput.value = '';
    el.typeFilter.value = 'all';
    el.sortSelect.value = 'timeline';
    updateStatusPillUI();
    updateDataModeUI();

    recomputeDerived();
    showWorkspace();
    renderAll();
    const count = parsed.meta.entryCount;
    showToast(`Loaded ${count} request${count === 1 ? '' : 's'} from ${filename}`);
  } catch (err) {
    el.landingError.textContent = err.message || 'Failed to parse HAR file.';
    el.landingError.classList.remove('hidden');
  }
}

function recomputeDerived() {
  if (!state.parsedOriginal) return;

  const scanCfg = {
    categories: state.sanitizeOptions.categories,
    customHeaders: state.sanitizeOptions.customHeaders,
    customPatterns: state.sanitizeOptions.customPatterns,
  };

  state.scanReport = scanHar(state.parsedOriginal, scanCfg);
  state.sanitizeResult = sanitizeHar(state.parsedOriginal.raw, state.sanitizeOptions);
  state.parsedSanitized = parseHar(state.sanitizeResult.sanitizedHar, state.parsedOriginal.sourceName);
  state.diagReport = analyzeDiagnostics(state.parsedOriginal);
  state.markdownReport = toMarkdownReport(
    state.parsedSanitized,
    state.scanReport,
    state.diagReport,
    {
      mode: state.sanitizeOptions.mode,
      totalChanges: state.sanitizeResult.totalChanges,
      modifiedEntries: state.sanitizeResult.modifiedEntries,
    }
  );
}

function showLanding() {
  el.viewLanding.classList.remove('hidden');
  el.viewWorkspace.classList.add('hidden');
  el.mainNav.classList.add('hidden');
  el.activeFilePill.classList.add('hidden');
  el.headerExportHarBtn.classList.add('hidden');
}

function showWorkspace() {
  el.viewLanding.classList.add('hidden');
  el.viewWorkspace.classList.remove('hidden');
  el.mainNav.classList.remove('hidden');
  el.activeFilePill.classList.remove('hidden');
  el.headerExportHarBtn.classList.remove('hidden');
  el.activeFileName.textContent = state.parsedOriginal.sourceName;
  switchMainView(state.activeView);
}

function switchMainView(view) {
  state.activeView = view;
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  el.panelWaterfall.classList.toggle('hidden', view !== 'waterfall');
  el.panelPrivacy.classList.toggle('hidden', view !== 'privacy');
  el.panelDiagnostics.classList.toggle('hidden', view !== 'diagnostics');
}

/* Rendering */
function renderAll() {
  if (!state.parsedOriginal) return;
  renderKPIs();
  renderWaterfall();
  renderInspector();
  renderPrivacyView();
  renderDiagnosticsView();
}

function renderKPIs() {
  const meta = state.parsedOriginal.meta;
  const scan = state.scanReport;
  const diag = state.diagReport;

  el.kpiRequests.textContent = String(meta.entryCount);
  el.kpiDomains.textContent = `${meta.domainCount} domain${meta.domainCount === 1 ? '' : 's'}`;

  el.kpiErrors.textContent = String(meta.errorCount);
  el.kpiErrors.className = `kpi-value ${meta.errorCount > 0 ? 'danger' : 'ok'}`;

  el.kpiDuration.textContent = formatDuration(meta.totalDurationMs);
  el.kpiCreator.textContent = meta.creator || 'HAR 1.2';

  el.kpiTransfer.textContent = formatBytes(meta.totalTransferBytes);
  el.kpiDecoded.textContent = `${formatBytes(meta.totalContentBytes)} decoded`;

  el.kpiSecrets.textContent = String(scan.totalFindings);
  el.kpiSecrets.className = `kpi-value ${scan.totalFindings > 0 ? 'warn' : 'ok'}`;
  el.kpiSecretsSub.textContent =
    scan.totalFindings > 0
      ? `Across ${scan.affectedEntries} request${scan.affectedEntries === 1 ? '' : 's'}`
      : 'No sensitive items detected';

  el.kpiHealth.textContent = `${diag.score}`;
  el.kpiHealth.className = `kpi-value ${diag.score >= 85 ? 'ok' : diag.score >= 60 ? 'warn' : 'danger'}`;

  el.navCountWaterfall.textContent = String(meta.entryCount);
  el.navCountPrivacy.textContent = String(scan.totalFindings);
  el.navCountPrivacy.className = `nav-badge ${scan.totalFindings > 0 ? 'warn' : ''}`;
  el.navCountDiag.textContent = String(diag.issues.length);
  el.navCountDiag.className = `nav-badge ${diag.counts.errors > 0 ? 'danger' : diag.counts.warnings > 0 ? 'warn' : ''}`;
}

function getActiveDataset() {
  return state.dataMode === 'sanitized' ? state.parsedSanitized : state.parsedOriginal;
}

function getFilteredEntries() {
  const dataset = getActiveDataset();
  if (!dataset) return [];

  const q = state.searchQuery.trim().toLowerCase();
  let list = dataset.entries.filter((entry) => {
    if (state.typeFilter !== 'all' && entry.resourceType !== state.typeFilter) return false;

    if (state.statusFilter === '2xx' && !(entry.status >= 200 && entry.status < 300)) return false;
    if (state.statusFilter === '3xx' && !(entry.status >= 300 && entry.status < 400)) return false;
    if (state.statusFilter === '4xx' && !(entry.status >= 400 && entry.status < 500)) return false;
    if (state.statusFilter === '5xx' && !(entry.status >= 500)) return false;
    if (state.statusFilter === 'errors' && !(entry.status === 0 || entry.status >= 400)) return false;
    if (state.statusFilter === 'secrets') {
      const hits = state.scanReport.byEntry.get(entry.index) || [];
      if (hits.length === 0) return false;
    }

    if (q) {
      const headerHit =
        entry.requestHeaders.some((h) => `${h.name}: ${h.value}`.toLowerCase().includes(q)) ||
        entry.responseHeaders.some((h) => `${h.name}: ${h.value}`.toLowerCase().includes(q));
      const bodyHit =
        (entry.postData?.text || '').toLowerCase().includes(q) ||
        (entry.responseContent?.encoding !== 'base64' && (entry.responseContent?.text || '').toLowerCase().includes(q));
      const basicHit =
        entry.url.toLowerCase().includes(q) ||
        entry.method.toLowerCase().includes(q) ||
        String(entry.status).includes(q) ||
        entry.mimeType.toLowerCase().includes(q);
      if (!basicHit && !headerHit && !bodyHit) return false;
    }

    return true;
  });

  if (state.sortBy === 'slowest') {
    list = [...list].sort((a, b) => b.durationMs - a.durationMs);
  } else if (state.sortBy === 'largest') {
    list = [...list].sort((a, b) => b.contentSize - a.contentSize);
  } else if (state.sortBy === 'status') {
    list = [...list].sort((a, b) => b.status - a.status);
  }

  return list;
}

function buildWaterfallBarHtml(entry, totalTimelineMs) {
  const timeline = Math.max(totalTimelineMs, 1);
  const leftPct = Math.min(98, (entry.startMs / timeline) * 100);
  const widthPct = Math.max(1.2, Math.min(100 - leftPct, (entry.durationMs / timeline) * 100));
  const t = entry.timings;
  const sum = Math.max(t.blocked + t.dns + t.connect + t.ssl + t.send + t.wait + t.receive, 0.001);

  const phases = [
    ['blocked', t.blocked, 'sw-blocked'],
    ['dns', t.dns, 'sw-dns'],
    ['connect', t.connect, 'sw-connect'],
    ['ssl', t.ssl, 'sw-ssl'],
    ['send', t.send, 'sw-send'],
    ['wait', t.wait, 'sw-wait'],
    ['receive', t.receive, 'sw-receive'],
  ];

  const segs = phases
    .filter(([, val]) => val > 0)
    .map(([, val, cls]) => `<span class="wf-seg ${cls}" style="width:${((val / sum) * 100).toFixed(2)}%"></span>`)
    .join('');

  const tooltip = `Start: +${formatDuration(entry.startMs)} | Total: ${formatDuration(entry.durationMs)} | Wait (TTFB): ${formatDuration(t.wait)} | Receive: ${formatDuration(t.receive)}`;

  return `
    <div class="wf-track" title="${escapeHtml(tooltip)}">
      <div class="wf-bar-group" style="left:${leftPct.toFixed(2)}%;width:${widthPct.toFixed(2)}%">
        ${segs || '<span class="wf-seg sw-blocked" style="width:100%"></span>'}
      </div>
    </div>
  `;
}

function renderWaterfall() {
  const dataset = getActiveDataset();
  const entries = getFilteredEntries();
  const totalTimeline = dataset.meta.totalDurationMs;

  el.visibleCountLabel.textContent = `Showing ${entries.length} of ${dataset.meta.entryCount} requests`;

  if (entries.length === 0) {
    el.waterfallTbody.innerHTML = '';
    el.waterfallEmpty.classList.remove('hidden');
    return;
  }
  el.waterfallEmpty.classList.add('hidden');

  const rowsHtml = entries
    .map((entry) => {
      const findings = state.scanReport.byEntry.get(entry.index) || [];
      const changes = state.sanitizeResult.changesByEntry.get(entry.index) || [];
      const isSelected = state.selectedEntryIndex === entry.index;

      let chipHtml = '';
      if (state.dataMode === 'sanitized' && changes.length > 0) {
        chipHtml = `<span class="secret-chip clean">${changes.length} redacted</span>`;
      } else if (findings.length > 0) {
        chipHtml = `<span class="secret-chip">${findings.length} secret${findings.length === 1 ? '' : 's'}</span>`;
      }

      return `
        <tr class="wf-row ${isSelected ? 'selected' : ''}" data-index="${entry.index}">
          <td class="col-idx">${entry.index + 1}</td>
          <td class="col-status"><span class="status-badge ${statusClass(entry.status)}">${entry.status || 'ERR'}</span></td>
          <td class="col-method"><span class="method-badge">${escapeHtml(entry.method)}</span></td>
          <td class="col-url url-cell">
            <div class="url-primary" title="${escapeHtml(entry.url)}">
              <span>${escapeHtml(entry.urlInfo.shortName)}</span>
              ${chipHtml}
            </div>
            <div class="url-host">${escapeHtml(entry.urlInfo.host)}</div>
          </td>
          <td class="col-type">${escapeHtml(RESOURCE_TYPES[entry.resourceType] || entry.resourceType)}</td>
          <td class="col-size">${escapeHtml(formatBytes(entry.transferSize))}</td>
          <td class="col-time">${escapeHtml(formatDuration(entry.durationMs))}</td>
          <td class="col-bar">${buildWaterfallBarHtml(entry, totalTimeline)}</td>
        </tr>
      `;
    })
    .join('');

  el.waterfallTbody.innerHTML = rowsHtml;
}

function formatBodyText(text, mimeType) {
  if (!text) return '';
  const mime = (mimeType || '').toLowerCase();
  if (mime.includes('json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }
  return text;
}

function renderInspector() {
  const dataset = getActiveDataset();
  if (state.selectedEntryIndex === null || !dataset || !dataset.entries[state.selectedEntryIndex]) {
    el.inspectorPane.classList.add('hidden');
    el.splitWorkspace.classList.remove('inspector-open');
    return;
  }

  const entry = dataset.entries[state.selectedEntryIndex];
  const findings = state.scanReport.byEntry.get(entry.index) || [];
  const changes = state.sanitizeResult.changesByEntry.get(entry.index) || [];

  el.inspectorPane.classList.remove('hidden');
  el.splitWorkspace.classList.add('inspector-open');

  el.inspMethod.textContent = entry.method;
  el.inspStatus.textContent = `${entry.status || 'ERR'} ${entry.statusText}`.trim();
  el.inspStatus.className = `status-badge ${statusClass(entry.status)}`;
  el.inspModePill.textContent = state.dataMode === 'sanitized' ? 'Sanitized Preview' : 'Original';
  el.inspModePill.className = `mode-pill ${state.dataMode === 'sanitized' ? 'sanitized' : ''}`;
  el.inspUrl.textContent = entry.url;
  el.inspPrivacyCount.textContent = String(findings.length);

  document.querySelectorAll('[data-insptab]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.insptab === state.inspectorTab);
  });

  if (state.inspectorTab === 'headers') {
    const changedFields = new Set(changes.map((c) => c.field.toLowerCase()));
    const findingLocations = new Set(findings.map((f) => f.location.toLowerCase()));

    const renderHeaderRows = (headers, side) => {
      if (!headers.length) return '<p class="muted-note">No headers recorded.</p>';
      return `
        <table class="kv-table">
          <tbody>
            ${headers
              .map((h) => {
                const key = `${side}.header.${String(h.name || '').toLowerCase()}`;
                const rowCls =
                  state.dataMode === 'sanitized' && changedFields.has(key)
                    ? 'redacted-row'
                    : findingLocations.has(key)
                    ? 'sensitive-row'
                    : '';
                return `<tr class="${rowCls}"><th>${escapeHtml(h.name)}</th><td>${escapeHtml(h.value)}</td></tr>`;
              })
              .join('')}
          </tbody>
        </table>
      `;
    };

    el.inspectorBody.innerHTML = `
      <div class="detail-section">
        <h4>General</h4>
        <table class="kv-table">
          <tbody>
            <tr><th>Protocol</th><td>${escapeHtml(entry.httpVersion || '—')}</td></tr>
            <tr><th>Server IP</th><td>${escapeHtml(entry.serverIPAddress || '—')}</td></tr>
            <tr><th>MIME Type</th><td>${escapeHtml(entry.mimeType)}</td></tr>
            <tr><th>Started</th><td>${escapeHtml(entry.startedDateTime || '—')} (+${escapeHtml(formatDuration(entry.startMs))})</td></tr>
            ${entry.redirectURL ? `<tr><th>Redirect URL</th><td>${escapeHtml(entry.redirectURL)}</td></tr>` : ''}
          </tbody>
        </table>
      </div>
      <div class="detail-section">
        <h4>Request Headers (${entry.requestHeaders.length})</h4>
        ${renderHeaderRows(entry.requestHeaders, 'request')}
      </div>
      <div class="detail-section">
        <h4>Response Headers (${entry.responseHeaders.length})</h4>
        ${renderHeaderRows(entry.responseHeaders, 'response')}
      </div>
    `;
    return;
  }

  if (state.inspectorTab === 'payload') {
    const queryHtml = entry.queryString.length
      ? `
        <div class="detail-section">
          <h4>Query Parameters (${entry.queryString.length})</h4>
          <table class="kv-table">
            <tbody>
              ${entry.queryString.map((q) => `<tr><th>${escapeHtml(q.name)}</th><td>${escapeHtml(q.value)}</td></tr>`).join('')}
            </tbody>
          </table>
        </div>
      `
      : '';

    let reqBodyHtml = '';
    if (entry.postData) {
      const formatted = formatBodyText(entry.postData.text || '', entry.postData.mimeType);
      reqBodyHtml = `
        <div class="detail-section">
          <h4>Request Body (${escapeHtml(entry.postData.mimeType || 'unknown')})</h4>
          ${
            formatted
              ? `<pre class="code-preview">${escapeHtml(truncateText(formatted, 12000))}</pre>`
              : entry.postData.params?.length
              ? `<table class="kv-table"><tbody>${entry.postData.params.map((p) => `<tr><th>${escapeHtml(p.name)}</th><td>${escapeHtml(p.value)}</td></tr>`).join('')}</tbody></table>`
              : '<p class="muted-note">Empty request payload.</p>'
          }
        </div>
      `;
    }

    let resBodyHtml = '<div class="detail-section"><h4>Response Body</h4><p class="muted-note">No response body captured in HAR.</p></div>';
    if (entry.responseContent && typeof entry.responseContent.text === 'string' && entry.responseContent.text.length > 0) {
      const isBase64 = entry.responseContent.encoding === 'base64';
      const isSafeImage = isBase64 && /^image\/(png|jpe?g|gif|webp)$/i.test(entry.mimeType);
      if (isSafeImage) {
        const src = `data:${entry.mimeType};base64,${entry.responseContent.text}`;
        resBodyHtml = `
          <div class="detail-section">
            <h4>Response Body (${escapeHtml(entry.mimeType)}, ${escapeHtml(formatBytes(entry.contentSize))})</h4>
            <img class="img-preview" src="${escapeHtml(src)}" alt="Base64 response image preview">
          </div>
        `;
      } else if (isBase64) {
        resBodyHtml = `
          <div class="detail-section">
            <h4>Response Body (base64, ${escapeHtml(formatBytes(entry.contentSize))})</h4>
            <pre class="code-preview">${escapeHtml(truncateText(entry.responseContent.text, 600))}</pre>
          </div>
        `;
      } else {
        const formatted = formatBodyText(entry.responseContent.text, entry.mimeType);
        resBodyHtml = `
          <div class="detail-section">
            <h4>Response Body (${escapeHtml(entry.mimeType)}, ${escapeHtml(formatBytes(entry.contentSize))})</h4>
            <pre class="code-preview">${escapeHtml(truncateText(formatted, 18000))}</pre>
          </div>
        `;
      }
    }

    el.inspectorBody.innerHTML = queryHtml + reqBodyHtml + resBodyHtml;
    return;
  }

  if (state.inspectorTab === 'cookies') {
    const renderCookies = (list) => {
      if (!list.length) return '<p class="muted-note">None recorded.</p>';
      return `
        <table class="kv-table">
          <tbody>
            ${list.map((c) => `<tr><th>${escapeHtml(c.name)}</th><td>${escapeHtml(c.value)}</td></tr>`).join('')}
          </tbody>
        </table>
      `;
    };
    el.inspectorBody.innerHTML = `
      <div class="detail-section">
        <h4>Request Cookies (${entry.requestCookies.length})</h4>
        ${renderCookies(entry.requestCookies)}
      </div>
      <div class="detail-section">
        <h4>Response Cookies (${entry.responseCookies.length})</h4>
        ${renderCookies(entry.responseCookies)}
      </div>
    `;
    return;
  }

  if (state.inspectorTab === 'timings') {
    const t = entry.timings;
    const total = Math.max(t.total, 0.01);
    const items = [
      ['Blocked', t.blocked, 'sw-blocked'],
      ['DNS Lookup', t.dns, 'sw-dns'],
      ['TCP Connect', t.connect, 'sw-connect'],
      ['TLS / SSL', t.ssl, 'sw-ssl'],
      ['Send', t.send, 'sw-send'],
      ['Wait (TTFB)', t.wait, 'sw-wait'],
      ['Receive', t.receive, 'sw-receive'],
    ];

    el.inspectorBody.innerHTML = `
      <div class="detail-section">
        <h4>Timing Breakdown (Total ${escapeHtml(formatDuration(t.total))})</h4>
        <div class="timing-list">
          ${items
            .map(([label, ms, cls]) => {
              const pct = Math.min(100, (ms / total) * 100);
              return `
                <div class="timing-row">
                  <span>${label}</span>
                  <div class="timing-bar-wrap">
                    <div class="timing-bar-fill ${cls}" style="width:${pct.toFixed(1)}%"></div>
                  </div>
                  <span class="mono" style="text-align:right">${escapeHtml(formatDuration(ms))}</span>
                </div>
              `;
            })
            .join('')}
        </div>
      </div>
    `;
    return;
  }

  // Privacy tab inside Inspector
  const diffsHtml = changes.length
    ? changes
        .map(
          (c) => `
          <div class="diff-card">
            <div class="diff-meta">
              <span class="diff-field">${escapeHtml(c.field)}</span>
              <span class="mini-badge">${escapeHtml(c.category)}</span>
            </div>
            <div class="diff-line diff-before">- ${escapeHtml(truncateText(c.before, 220))}</div>
            <div class="diff-line diff-after">+ ${escapeHtml(truncateText(c.after, 220))}</div>
          </div>
        `
        )
        .join('')
    : '<p class="muted-note">No fields modified on this request with current sanitization rules.</p>';

  el.inspectorBody.innerHTML = `
    <div class="detail-section">
      <h4>Redaction Preview (${changes.length} change${changes.length === 1 ? '' : 's'})</h4>
      ${diffsHtml}
    </div>
  `;
}

function renderPrivacyView() {
  const scan = state.scanReport;
  const san = state.sanitizeResult;

  el.sanitizeSummaryBadge.textContent = `${san.totalChanges} field${san.totalChanges === 1 ? '' : 's'} redacted`;
  el.privDiffCount.textContent = String(san.totalChanges);
  el.privFindingsCount.textContent = String(scan.totalFindings);

  el.saltInput.value = state.sanitizeOptions.salt;
  el.saltConfigBlock.classList.toggle('hidden', state.sanitizeOptions.mode !== 'pseudonymize');
  el.optStripBinary.checked = !!state.sanitizeOptions.stripBinaryBodies;
  el.optStripAllBodies.checked = !!state.sanitizeOptions.stripAllResponseBodies;

  // Custom regex error display
  if (scan.customPatternErrors.length > 0) {
    el.customPatternErrors.textContent = scan.customPatternErrors
      .map((e) => `Invalid regex "${e.pattern}": ${e.error}`)
      .join(' | ');
    el.customPatternErrors.classList.remove('hidden');
  } else {
    el.customPatternErrors.classList.add('hidden');
  }

  // Category checkboxes
  el.categoryToggles.innerHTML = Object.values(FINDING_CATEGORIES)
    .map((cat) => {
      const checked = !!state.sanitizeOptions.categories[cat.id];
      const hits = scan.byCategory[cat.id] || 0;
      return `
        <label class="checkbox-row" title="${escapeHtml(cat.description)}">
          <input type="checkbox" data-cat="${cat.id}" ${checked ? 'checked' : ''}>
          <span>${escapeHtml(cat.label)}</span>
          <span class="cat-count ${hits > 0 ? 'has-hits' : ''}">${hits}</span>
        </label>
      `;
    })
    .join('');

  // Severity bar
  if (scan.totalFindings === 0) {
    el.privacySeverityBar.innerHTML = '<span class="sev-chip sev-ok">Clean — No sensitive patterns matched active rules</span>';
  } else {
    el.privacySeverityBar.innerHTML = `
      <span class="sev-chip sev-high">High: ${scan.severityCounts.high}</span>
      <span class="sev-chip sev-medium">Medium: ${scan.severityCounts.medium}</span>
      <span class="sev-chip sev-low">Low: ${scan.severityCounts.low}</span>
      <span class="sev-chip sev-ok">Redacted: ${san.totalChanges} fields across ${san.modifiedEntries} requests</span>
    `;
  }

  document.querySelectorAll('[data-privtab]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.privtab === state.privacyTab);
  });

  if (state.privacyTab === 'diff') {
    if (san.changes.length === 0) {
      el.privacyResultsBody.innerHTML = '<div class="empty-state">No changes will be applied with the current rules.</div>';
      return;
    }
    const subset = san.changes.slice(0, 150);
    el.privacyResultsBody.innerHTML =
      subset
        .map((c) => {
          const entry = state.parsedOriginal.entries[c.entryIndex];
          return `
            <div class="diff-card">
              <div class="diff-meta">
                <div>
                  <span class="diff-field">${escapeHtml(c.field)}</span>
                  <span class="muted-note"> · #${c.entryIndex + 1} ${escapeHtml(entry?.method || '')} ${escapeHtml(entry?.urlInfo.shortName || '')}</span>
                </div>
                <button class="btn-ghost-xs jump-entry-btn" data-jump="${c.entryIndex}" type="button">Inspect &rarr;</button>
              </div>
              <div class="diff-line diff-before">- ${escapeHtml(truncateText(c.before, 240))}</div>
              <div class="diff-line diff-after">+ ${escapeHtml(truncateText(c.after, 240))}</div>
            </div>
          `;
        })
        .join('') +
      (san.changes.length > subset.length
        ? `<p class="muted-note">Showing first ${subset.length} of ${san.changes.length} redacted fields. All ${san.changes.length} changes are included in exported HAR.</p>`
        : '');
  } else {
    if (scan.findings.length === 0) {
      el.privacyResultsBody.innerHTML = '<div class="empty-state">No sensitive findings detected.</div>';
      return;
    }
    const subset = scan.findings.slice(0, 150);
    el.privacyResultsBody.innerHTML = subset
      .map((f) => {
        const entry = state.parsedOriginal.entries[f.entryIndex];
        const cat = FINDING_CATEGORIES[f.category];
        return `
          <div class="diff-card">
            <div class="diff-meta">
              <div>
                <span class="sev-badge sev-${f.severity}">${escapeHtml(f.severity.toUpperCase())}</span>
                <strong>${escapeHtml(cat?.label || f.category)}</strong>
                <span class="muted-note"> · #${f.entryIndex + 1} ${escapeHtml(entry?.urlInfo.shortName || '')}</span>
              </div>
              <button class="btn-ghost-xs jump-entry-btn" data-jump="${f.entryIndex}" type="button">Inspect &rarr;</button>
            </div>
            <div class="diff-field">${escapeHtml(f.location)}</div>
            <div class="diff-line diff-before">${escapeHtml(f.preview)}</div>
          </div>
        `;
      })
      .join('');
  }
}

function renderDiagnosticsView() {
  const diag = state.diagReport;

  el.diagBadges.innerHTML = `
    <span class="sev-chip sev-high">${diag.counts.errors} Errors</span>
    <span class="sev-chip sev-medium">${diag.counts.warnings} Warnings</span>
    <span class="sev-chip sev-low">${diag.counts.infos} Info</span>
  `;

  if (diag.issues.length === 0) {
    el.diagIssuesList.innerHTML = '<div class="empty-state">No performance or reliability issues flagged in this trace.</div>';
  } else {
    el.diagIssuesList.innerHTML = diag.issues
      .map(
        (issue) => `
        <button class="issue-item sev-${issue.severity}" data-jump="${issue.entryIndex}" type="button">
          <div class="issue-top">
            <span class="sev-badge sev-${issue.severity === 'error' ? 'high' : issue.severity === 'warning' ? 'medium' : 'low'}">${escapeHtml(issue.category)}</span>
            <span class="issue-title">${escapeHtml(issue.title)}</span>
          </div>
          <div class="issue-detail">${escapeHtml(issue.detail)}</div>
        </button>
      `
      )
      .join('');
  }

  el.diagDomainsTbody.innerHTML = diag.domains
    .map(
      (d) => `
      <tr>
        <td class="mono">${escapeHtml(d.host)}</td>
        <td class="num">${d.requests}</td>
        <td class="num">${d.errors > 0 ? `<span style="color:var(--danger);font-weight:700">${d.errors}</span>` : '0'}</td>
        <td class="num">${escapeHtml(formatBytes(d.transferBytes))}</td>
        <td class="num">${escapeHtml(formatDuration(d.maxDurationMs))}</td>
      </tr>
    `
    )
    .join('');

  el.diagMarkdownPreview.textContent = state.markdownReport;
}

function updateStatusPillUI() {
  document.querySelectorAll('.status-pills .pill').forEach((p) => {
    p.classList.toggle('active', p.dataset.status === state.statusFilter);
  });
}

function updateDataModeUI() {
  el.modeOriginalBtn.classList.toggle('active', state.dataMode === 'original');
  el.modeSanitizedBtn.classList.toggle('active', state.dataMode === 'sanitized');
}

function downloadSanitizedHar() {
  if (!state.sanitizeResult || !state.parsedOriginal) return;
  const baseName = state.parsedOriginal.sourceName.replace(/\.har$/i, '').replace(/\.json$/i, '');
  const filename = `${baseName}.sanitized.har`;
  const json = JSON.stringify(state.sanitizeResult.sanitizedHar, null, 2);
  triggerDownload(filename, json, 'application/json');
  showToast(`Downloaded ${filename} (${state.sanitizeResult.totalChanges} redactions)`);
}

function jumpToEntry(index) {
  state.selectedEntryIndex = index;
  switchMainView('waterfall');
  renderWaterfall();
  renderInspector();
  const row = el.waterfallTbody.querySelector(`tr[data-index="${index}"]`);
  if (row) row.scrollIntoView({ block: 'nearest' });
}

/* Sample Cards Initialization */
function renderSampleCards() {
  el.sampleCards.innerHTML = Object.values(SAMPLE_TRACES)
    .map(
      (s) => `
      <button class="sample-card" data-sample="${s.id}" type="button">
        <div class="sample-card-title">
          <span>${escapeHtml(s.name)}</span>
          <span class="btn-ghost-xs">Load &rarr;</span>
        </div>
        <div class="sample-card-desc">${escapeHtml(s.description)}</div>
      </button>
    `
    )
    .join('');
}

/* Event Wiring */
function bindEvents() {
  // Theme toggle
  el.themeToggleBtn.addEventListener('click', () => {
    const current = document.documentElement.getAttribute('data-theme');
    applyTheme(current === 'dark' ? 'light' : 'dark');
  });

  // Home / Load new
  el.brandHomeBtn.addEventListener('click', () => {
    if (state.parsedOriginal) showLanding();
  });
  el.loadNewBtn.addEventListener('click', showLanding);

  // Main nav
  el.mainNav.addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-tab');
    if (!btn) return;
    switchMainView(btn.dataset.view);
  });

  // KPI shortcuts
  el.kpiPrivacyCard.addEventListener('click', () => switchMainView('privacy'));
  el.kpiHealthCard.addEventListener('click', () => switchMainView('diagnostics'));

  // File Drop & Browse
  el.browseFileBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    el.fileInput.click();
  });
  el.dropzone.addEventListener('click', (e) => {
    if (e.target.closest('button')) return;
    el.fileInput.click();
  });
  el.dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      el.fileInput.click();
    }
  });

  const handleFile = (file) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => loadHarData(String(reader.result || ''), file.name);
    reader.onerror = () => {
      el.landingError.textContent = 'Could not read the selected file.';
      el.landingError.classList.remove('hidden');
    };
    reader.readAsText(file);
  };

  el.fileInput.addEventListener('change', (e) => {
    handleFile(e.target.files?.[0]);
    el.fileInput.value = '';
  });

  ['dragenter', 'dragover'].forEach((ev) => {
    el.dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      el.dropzone.classList.add('drag-over');
    });
  });
  ['dragleave', 'drop'].forEach((ev) => {
    el.dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      el.dropzone.classList.remove('drag-over');
    });
  });
  el.dropzone.addEventListener('drop', (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) handleFile(file);
  });

  // Paste JSON panel
  el.togglePasteBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    el.pastePanel.classList.toggle('hidden');
    if (!el.pastePanel.classList.contains('hidden')) el.pasteTextarea.focus();
  });
  el.cancelPasteBtn.addEventListener('click', () => {
    el.pastePanel.classList.add('hidden');
  });
  el.parsePasteBtn.addEventListener('click', () => {
    loadHarData(el.pasteTextarea.value, 'pasted-trace.har');
  });

  // Sample loaders
  el.sampleCards.addEventListener('click', (e) => {
    const card = e.target.closest('[data-sample]');
    if (!card) return;
    const sample = SAMPLE_TRACES[card.dataset.sample];
    if (sample) loadHarData(sample.har, sample.filename);
  });

  // Waterfall filters
  el.searchInput.addEventListener('input', () => {
    state.searchQuery = el.searchInput.value;
    renderWaterfall();
  });
  el.typeFilter.addEventListener('change', () => {
    state.typeFilter = el.typeFilter.value;
    renderWaterfall();
  });
  el.sortSelect.addEventListener('change', () => {
    state.sortBy = el.sortSelect.value;
    renderWaterfall();
  });
  document.querySelector('.status-pills').addEventListener('click', (e) => {
    const pill = e.target.closest('.pill');
    if (!pill) return;
    state.statusFilter = pill.dataset.status;
    updateStatusPillUI();
    renderWaterfall();
  });
  el.resetFiltersBtn.addEventListener('click', () => {
    state.searchQuery = '';
    state.statusFilter = 'all';
    state.typeFilter = 'all';
    state.sortBy = 'timeline';
    el.searchInput.value = '';
    el.typeFilter.value = 'all';
    el.sortSelect.value = 'timeline';
    updateStatusPillUI();
    renderWaterfall();
  });

  // Original vs Sanitized preview toggle
  el.modeOriginalBtn.addEventListener('click', () => {
    state.dataMode = 'original';
    updateDataModeUI();
    renderWaterfall();
    renderInspector();
  });
  el.modeSanitizedBtn.addEventListener('click', () => {
    state.dataMode = 'sanitized';
    updateDataModeUI();
    renderWaterfall();
    renderInspector();
  });

  // Waterfall row selection
  el.waterfallTbody.addEventListener('click', (e) => {
    const row = e.target.closest('.wf-row');
    if (!row) return;
    state.selectedEntryIndex = Number(row.dataset.index);
    renderWaterfall();
    renderInspector();
  });

  // Inspector controls
  el.closeInspectorBtn.addEventListener('click', () => {
    state.selectedEntryIndex = null;
    renderWaterfall();
    renderInspector();
  });
  document.querySelector('.inspector-pane .subtabs').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-insptab]');
    if (!btn) return;
    state.inspectorTab = btn.dataset.insptab;
    renderInspector();
  });
  el.copySafeCurlBtn.addEventListener('click', () => {
    if (state.selectedEntryIndex === null) return;
    const rawSanEntry = state.parsedSanitized.entries[state.selectedEntryIndex]?.raw;
    if (rawSanEntry) copyToClipboard(toCurlCommand(rawSanEntry), 'Copied sanitized cURL command');
  });
  el.copyRawCurlBtn.addEventListener('click', () => {
    if (state.selectedEntryIndex === null) return;
    const rawEntry = state.parsedOriginal.entries[state.selectedEntryIndex]?.raw;
    if (rawEntry) copyToClipboard(toCurlCommand(rawEntry), 'Copied raw cURL command (contains unredacted data)');
  });

  // Privacy controls
  document.querySelectorAll('input[name="redact-mode"]').forEach((radio) => {
    radio.addEventListener('change', () => {
      if (!radio.checked) return;
      state.sanitizeOptions.mode = radio.value;
      recomputeDerived();
      renderAll();
    });
  });

  el.saltInput.addEventListener('input', () => {
    state.sanitizeOptions.salt = el.saltInput.value || 'default-salt';
    recomputeDerived();
    renderAll();
  });
  el.regenSaltBtn.addEventListener('click', () => {
    state.sanitizeOptions.salt = generateSalt(8);
    recomputeDerived();
    renderAll();
    showToast('Generated new session salt');
  });

  el.categoryToggles.addEventListener('change', (e) => {
    const cb = e.target.closest('input[data-cat]');
    if (!cb) return;
    state.sanitizeOptions.categories[cb.dataset.cat] = cb.checked;
    recomputeDerived();
    renderAll();
  });

  el.optStripBinary.addEventListener('change', () => {
    state.sanitizeOptions.stripBinaryBodies = el.optStripBinary.checked;
    recomputeDerived();
    renderAll();
  });
  el.optStripAllBodies.addEventListener('change', () => {
    state.sanitizeOptions.stripAllResponseBodies = el.optStripAllBodies.checked;
    recomputeDerived();
    renderAll();
  });

  el.customHeadersInput.addEventListener('input', () => {
    state.sanitizeOptions.customHeaders = el.customHeadersInput.value
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    recomputeDerived();
    renderAll();
  });

  el.customPatternsInput.addEventListener('input', () => {
    state.sanitizeOptions.customPatterns = el.customPatternsInput.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    recomputeDerived();
    renderAll();
  });

  document.querySelector('.privacy-results .subtabs').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-privtab]');
    if (!btn) return;
    state.privacyTab = btn.dataset.privtab;
    renderPrivacyView();
  });

  el.previewSanitizedWaterfallBtn.addEventListener('click', () => {
    state.dataMode = 'sanitized';
    updateDataModeUI();
    switchMainView('waterfall');
    renderWaterfall();
    renderInspector();
  });

  el.privacyResultsBody.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-jump]');
    if (!btn) return;
    jumpToEntry(Number(btn.dataset.jump));
  });

  // Export buttons
  el.headerExportHarBtn.addEventListener('click', downloadSanitizedHar);
  el.privacyDownloadHarBtn.addEventListener('click', downloadSanitizedHar);
  el.privacyCopyJsonBtn.addEventListener('click', () => {
    if (!state.sanitizeResult) return;
    copyToClipboard(
      JSON.stringify(state.sanitizeResult.sanitizedHar, null, 2),
      'Copied sanitized HAR JSON to clipboard'
    );
  });

  // Diagnostics interactions
  el.diagIssuesList.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-jump]');
    if (!btn) return;
    jumpToEntry(Number(btn.dataset.jump));
  });
  el.copyMdBtn.addEventListener('click', () => {
    if (state.markdownReport) copyToClipboard(state.markdownReport, 'Copied Markdown incident report');
  });
  el.downloadMdBtn.addEventListener('click', () => {
    if (!state.markdownReport || !state.parsedOriginal) return;
    const baseName = state.parsedOriginal.sourceName.replace(/\.har$/i, '').replace(/\.json$/i, '');
    triggerDownload(`${baseName}-report.md`, state.markdownReport, 'text/markdown');
    showToast(`Downloaded ${baseName}-report.md`);
  });

  // Keyboard shortcuts
  document.addEventListener('keydown', (e) => {
    const inInput = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName);
    if (e.key === '/' && !inInput && state.parsedOriginal && state.activeView === 'waterfall') {
      e.preventDefault();
      el.searchInput.focus();
      return;
    }
    if (e.key === 'Escape' && state.selectedEntryIndex !== null && state.activeView === 'waterfall') {
      state.selectedEntryIndex = null;
      renderWaterfall();
      renderInspector();
      return;
    }
    if (!inInput && state.parsedOriginal && state.activeView === 'waterfall' && (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'j' || e.key === 'k')) {
      const visible = getFilteredEntries();
      if (!visible.length) return;
      e.preventDefault();
      const curPos = visible.findIndex((item) => item.index === state.selectedEntryIndex);
      const delta = e.key === 'ArrowDown' || e.key === 'j' ? 1 : -1;
      const nextPos = curPos === -1 ? 0 : Math.max(0, Math.min(visible.length - 1, curPos + delta));
      state.selectedEntryIndex = visible[nextPos].index;
      renderWaterfall();
      renderInspector();
    }
  });
}

/* Bootstrap */
initTheme();
renderSampleCards();
bindEvents();
