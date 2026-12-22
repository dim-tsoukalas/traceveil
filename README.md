# TraceVeil

**Privacy-first, zero-dependency HAR 1.2 Waterfall Inspector & Secret Sanitizer — running 100% locally in your browser.**

---

## The Problem

When debugging frontend or API issues, developers and QA engineers routinely export `.har` (HTTP Archive) files from Chrome, Firefox, or Safari DevTools to attach to GitHub issues, Jira tickets, or support threads.

That creates two painful problems:

1. **Silent Credential Leakage**: Raw `.har` files capture live `Authorization` headers, `Cookie` / `Set-Cookie` tokens, JWTs, API keys, CSRF tokens, passwords inside JSON/form POST bodies, query-string tokens, OAuth redirect URLs, emails, and IP addresses. Manually redacting a large JSON trace is tedious and error-prone (for example, scrubbing `request.cookies` while forgetting the raw `Cookie` header or `request.url`).
2. **Untrusted Online Viewers**: Pasting production traces into hosted web HAR analyzers sends live session credentials to third-party servers.

## The Solution

**TraceVeil** is a standalone, open-source browser application that lets you inspect network waterfalls, audit performance bottlenecks, automatically detect and redact sensitive data across every layer of the HAR 1.2 schema, and export safe `.har` files, sanitized `cURL` commands, and Markdown incident reports — with **zero dependencies, zero build step, and zero network requests**.

---

## Key Features

- **Interactive Network Waterfall & Inspector**
  - Color-coded HAR 1.2 timing bars (`Blocked`, `DNS`, `Connect`, `TLS/SSL`, `Send`, `Wait / TTFB`, `Receive`), properly accounting for HAR 1.2's nested `ssl`-within-`connect` semantics and `-1` omitted phases.
  - Filter by search query (across URL, headers, and bodies), HTTP status buckets (`2xx`, `3xx`, `4xx`, `5xx`, `Errors`, `Has Secrets`), and resource type; sort by timeline, slowest, largest, or status.
  - Split-pane inspector with formatted JSON payloads, base64 image previews, cookies, detailed timing charts, and keyboard navigation (`/` to search, `j`/`k` or arrows to navigate, `Esc` to close).
  - **Live Original vs. Sanitized Preview**: Toggle the entire waterfall and inspector between original and sanitized views before downloading.
- **Automated Privacy Scanner & Immutable Sanitizer**
  - Detects and scrubs sensitive data consistently across:
    - Request & response headers (`Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-CSRF-Token`, `Cookie`, `Set-Cookie`, etc.)
    - Structured `request.cookies[]` and `response.cookies[]`
    - `request.url` query strings, `request.queryString[]`, and `response.redirectURL`
    - JSON, URL-encoded form (`postData.text` and `postData.params[]`), and plain-text bodies
    - Embedded JWTs (`eyJ...`), AWS/GitHub/Stripe/Slack/Google/SendGrid API keys, email addresses, and IPv4 addresses (`serverIPAddress`, `X-Forwarded-For`, payloads)
    - User-defined custom header names and custom regex patterns (with live regex validation)
  - **Three Redaction Modes**:
    - **Pseudonymize (Default)**: Replaces secrets with deterministic salted SHA-256 tokens (e.g., `[JWT:a3f8c219]`, `[COOKIE:8dfea6cb]`). Identical tokens map to identical hashes within a session salt so engineers can still trace session correlation across requests without exposing real credentials.
    - **Mask**: Replaces secrets with fixed readable placeholders (e.g., `[REDACTED:AUTH_HEADER]`).
    - **Strip**: Removes sensitive auth/cookie headers and cookie arrays entirely while masking inline body secrets.
  - Preserves debugging context such as `Bearer ` auth schemes and `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`, `Path`, `Domain`).
  - Optional stripping of base64/binary response bodies or all response bodies.
  - Interactive **Before / After Redaction Diff** viewer for human verification before export.
- **Performance & Reliability Diagnostics**
  - Computes a trace health score (`0–100`) and flags `5xx` server errors, `4xx` client errors, aborted/blocked (`status 0`) requests, slow TTFB, large payloads (`>= 500 KB`), uncompressed text responses (`>= 15 KB`), `3xx` redirect overhead, and missing cache headers on static assets.
  - Domain breakdown table and click-to-jump from any issue straight to the corresponding request in the waterfall.
- **Safe Exporters**
  - **Download Sanitized `.har`** (immutable deep clone; original data is never overwritten).
  - **Copy Sanitized `cURL`** (POSIX single-quote escaped, strips HTTP/2 pseudo-headers) or Raw `cURL`.
  - **Shareable Markdown Incident Report** generated using sanitized URLs so pasted GitHub/Jira summaries never leak tokens.
- **Built-in Synthetic Sample Traces**
  - Includes two realistic fictional sample HARs (*Checkout API 502 Outage* and *OAuth Redirect & GraphQL Auth Refresh*) so you can explore every feature immediately without uploading a file.
- **Dark & Light Themes + Responsive Design**
  - Works smoothly across desktop split-pane workspaces and narrow mobile viewports.

---

## Quick Start

TraceVeil requires **no build tools, no package manager, and no external servers**. Because modern browsers block ES module imports (`<script type="module">`) over the `file://` protocol, serve the project folder with any local static file server:

```bash
python3 -m http.server 8080
```

Then open [http://localhost:8080](http://localhost:8080) in Chrome, Firefox, Edge, or Safari.

> **Tip:** To capture a HAR file in Chrome/Firefox DevTools, open the **Network** tab, reproduce the issue, right-click any request, and choose **Save all as HAR with content**.

---

## Privacy & Security Architecture

- **Strict Content Security Policy**: `index.html` enforces `default-src 'self'; connect-src 'none'; img-src 'self' data:` — the browser itself blocks `fetch`, `XMLHttpRequest`, `WebSocket`, and `sendBeacon` from making any outbound network calls.
- **Zero External Assets**: No external fonts, CDNs, analytics, or third-party scripts.
- **Pure-JS SHA-256**: Deterministic pseudonymization uses a self-contained FIPS 180-4 SHA-256 implementation (`src/core/hash.js`) with a session-scoped random salt (`crypto.getRandomValues`).
- **XSS Resilience**: All untrusted strings from HAR files (URLs, headers, cookies, payloads) are strictly HTML-escaped before DOM rendering.

---

## Project Structure

```text
.
├── index.html                  # Main SPA entry point (strict CSP)
├── styles.css                  # Responsive dark/light DevTools-inspired styles
├── src/
│   ├── app.js                  # UI controller, state management, keyboard shortcuts
│   ├── core/
│   │   ├── har-parser.js       # HAR 1.2 validation, normalization, timing math
│   │   ├── scanner.js          # Credential, token & PII detection engine
│   │   ├── sanitizer.js        # Immutable HAR redactor (pseudonymize/mask/strip)
│   │   ├── diagnostics.js      # Performance & reliability audit engine
│   │   ├── exporter.js         # Safe cURL, Markdown report & file download helpers
│   │   └── hash.js             # Zero-dependency FIPS 180-4 SHA-256 & salt generator
│   └── data/
│       └── samples.js          # Built-in synthetic HAR 1.2 demo traces
├── tests/
│   ├── test_core.js            # Unit & integration test suite (15 tests)
│   ├── test_suite.html         # Browser-runnable unit test page
│   └── run_tests.py            # Automated headless Chrome CDP runner (unit + E2E)
├── LICENSE                     # MIT License
└── README.md
```

---

## Testing & Actual Test Results

### Running Tests

You can run the full automated suite (unit, integration, end-to-end UI, responsive overflow, and XSS checks) in headless Google Chrome using Python 3's standard library (zero pip/npm packages required):

```bash
python3 tests/run_tests.py
```

Alternatively, start `python3 -m http.server 8080` and open `http://localhost:8080/tests/test_suite.html` in any browser to view the core unit test suite interactively.

### Actual Verified Test Results

Executed locally via `python3 tests/run_tests.py` against headless Google Chrome (`--headless=new`) on Python 3.14.8:

- **Phase 1 — Core Unit & Integration Tests (`15 / 15 passed`, 0 failures)**:
  - `sha256Hex matches official NIST FIPS 180-4 test vectors` (including multi-byte UTF-8 verified against Python `hashlib.sha256`)
  - `pseudonymize is deterministic for same salt and distinct across salts/values`
  - `parseHar rejects empty, malformed, and non-HAR JSON`
  - `normalizeTimings handles HAR 1.2 nested ssl inside connect and negative values`
  - `parseHar accurately parses Checkout sample trace metrics and types`
  - `scanHar detects all expected sensitive categories in Checkout sample`
  - `scanHar handles invalid custom regex gracefully without throwing`
  - `sanitizeHar is strictly immutable and leaves zero known secrets in Checkout sample` (verified zero residual leaks, preserved `Set-Cookie` security flags, and identical pseudonym tokens across repeated `Authorization` headers)
  - `sanitizeHar leaves zero secrets in OAuth/GraphQL sample including redirectURL and form params`
  - `sanitizeHar strip mode removes auth/cookie headers and clears cookie arrays`
  - `sanitizeHar supports stripBinaryBodies, stripAllResponseBodies, and custom rules`
  - `analyzeDiagnostics detects errors, slow TTFB, uncompressed JSON, and missing cache headers`
  - `analyzeDiagnostics flags aborted status 0 and 302 redirects in OAuth sample`
  - `toCurlCommand escapes single quotes and omits HTTP/2 pseudo-headers`
  - `toMarkdownReport generates safe incident summary without leaked tokens`
- **Phase 2 — End-to-End Browser UI, Security & Responsive Tests (`7 / 7 passed`, 0 console/runtime errors)**:
  - Landing view renders cleanly with sample traces
  - Loading sample populates KPIs, waterfall, and request inspector
  - Status filtering and live Sanitized Preview work accurately
  - Privacy & Sanitizer tab updates live diffs, redaction modes, and regex validation
  - Diagnostics audit, safe Markdown report, and jump-to-request work
  - Untrusted HAR content with `<img onerror=...>` / `<script>` payloads is safely escaped (no XSS execution)
  - Light theme and 390px mobile responsive layout render with zero horizontal overflow

Visual layouts were also verified via headless Chrome screenshots across Landing, Waterfall + Inspector, Privacy & Sanitizer, Diagnostics, and 390px Light-mode mobile views.

---

## Known Limitations

- **Very Large HAR Files (> 30–50 MB)**: Because the entire HAR JSON is parsed and deep-cloned synchronously in the browser main thread, multi-hundred-megabyte captures (for example, recordings containing full video/binary responses) may cause temporary UI lag or hit browser memory limits. For very large traces, consider exporting without response bodies or enabling *Strip binary bodies*.
- **Heuristic Secret Detection**: Built-in detection covers common HTTP auth headers, cookies, JWTs, standard provider key prefixes (AWS, GitHub, Stripe, Slack, Google, Square, SendGrid), common credential field names (`password`, `token`, `secret`, `api_key`, etc.), emails, and IPv4 addresses. Proprietary token formats or non-standard field names require adding a custom header name or custom regex rule, and you should always inspect the **Before / After Diff** tab before sharing sensitive traces externally.
- **Base64 & Binary Payloads**: Base64-encoded response bodies are not decoded or scanned for embedded secrets; use the *Strip base64 / binary response bodies* option if binary responses may contain private user files or screenshots.
- **Text Scanning Cap per Field**: To keep UI responsiveness snappy on huge minified JavaScript bundles, pattern scanning samples the first 512 KB of an individual text field (though full sanitization still runs across text payloads).
- **Local Server Requirement**: Opening `index.html` directly via `file://` is restricted by browser ES module CORS policies (the app displays an inline reminder banner if opened over `file://`). Serve via `python3 -m http.server` or any local web server.
- **IPv6 & Multipart Form Parsing**: Built-in IP detection targets IPv4 addresses (IPv6 literals are not auto-redacted unless matched by a custom regex), and complex raw `multipart/form-data` text bodies rely on pattern/custom-regex scanning rather than full MIME boundary parsing.

---

## License

MIT License — see [LICENSE](./LICENSE).
