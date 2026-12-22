#!/usr/bin/env python3
"""
TraceVeil Automated Browser Test Runner (Unit + Integration + E2E UI + XSS Security).
Uses only Python standard library + local headless Google Chrome via Chrome DevTools Protocol.

Usage:
    python3 tests/run_tests.py
    python3 tests/run_tests.py --screenshot-dir /path/to/shots
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def start_static_server(directory: str):
    handler = lambda *args, **kwargs: QuietHandler(*args, directory=directory, **kwargs)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


class MinimalCDPClient:
    """Tiny RFC-6455 WebSocket client for Chrome DevTools Protocol using stdlib only."""

    def __init__(self, ws_url: str):
        parsed = urllib.parse.urlparse(ws_url)
        self.host = parsed.hostname
        self.port = parsed.port
        self.path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.sock = socket.create_connection((self.host, self.port), timeout=20)
        self.sock.settimeout(20)
        self._handshake()
        self.msg_id = 0
        self.events = []

    def _handshake(self):
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake closed unexpectedly")
            resp += chunk
        if b"101" not in resp.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"WebSocket handshake failed: {resp!r}")

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise RuntimeError("WebSocket closed while reading frame")
            buf.extend(chunk)
        return bytes(buf)

    def _send_text(self, text: str):
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> dict:
        fragments = bytearray()
        while True:
            b1, b2 = self._recv_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else None
            data = self._recv_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:  # close
                raise RuntimeError("WebSocket closed by browser")
            if opcode == 0x9:  # ping -> pong
                continue
            fragments.extend(data)
            if fin:
                return json.loads(fragments.decode("utf-8"))

    def call(self, method: str, params: dict | None = None) -> dict:
        self.msg_id += 1
        req_id = self.msg_id
        payload = {"id": req_id, "method": method}
        if params:
            payload["params"] = params
        self._send_text(json.dumps(payload))
        while True:
            msg = self._recv_message()
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)

    def eval_js(self, expr: str):
        res = self.call(
            "Runtime.evaluate",
            {"expression": expr, "awaitPromise": True, "returnByValue": True},
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def wait_for(self, expr: str, timeout_s: float = 10.0):
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            val = self.eval_js(expr)
            if val:
                return val
            time.sleep(0.1)
        raise TimeoutError(f"Timed out waiting for: {expr}")

    def screenshot(self, filepath: str):
        res = self.call("Page.captureScreenshot", {"format": "png"})
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "wb") as f:
            f.write(base64.b64decode(res["data"]))

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def launch_chrome(debug_port: int, user_data_dir: str):
    chrome_bin = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome_bin:
        raise RuntimeError("No Chrome/Chromium binary found in PATH")
    cmd = [
        chrome_bin,
        "--headless=new",
        f"--remote-debugging-port={debug_port}",
        f"--user-data-dir={user_data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-gpu",
        "--disable-background-networking",
        "--window-size=1440,900",
        "about:blank",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 12
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{debug_port}/json/list", timeout=1) as r:
                targets = json.loads(r.read().decode("utf-8"))
                page_targets = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
                if page_targets:
                    return proc, page_targets[0]["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.15)
    proc.terminate()
    raise RuntimeError("Timed out waiting for Chrome DevTools endpoint")


def run_suite(screenshot_dir: str | None = None):
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    server, http_port = start_static_server(project_dir)
    debug_port = find_free_port()
    user_data_dir = tempfile.mkdtemp(prefix="traceveil_chrome_")
    proc = None
    cdp = None

    try:
        proc, ws_url = launch_chrome(debug_port, user_data_dir)
        cdp = MinimalCDPClient(ws_url)
        cdp.call("Page.enable")
        cdp.call("Runtime.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440,
            "height": 900,
            "deviceScaleFactor": 1,
            "mobile": False,
        })

        # ---------------------------------------------------------
        # PHASE 1: Unit & Integration Tests (tests/test_suite.html)
        # ---------------------------------------------------------
        print("=== Phase 1: Core Unit & Integration Tests ===")
        cdp.events.clear()
        cdp.call("Page.navigate", {"url": f"http://127.0.0.1:{http_port}/tests/test_suite.html"})
        report = cdp.wait_for("window.__TEST_RESULTS__", timeout_s=10)

        for r in report["results"]:
            status = "PASS" if r["passed"] else "FAIL"
            print(f"  [{status}] {r['name']} ({r['durationMs']} ms)")
            if not r["passed"]:
                print(f"         {r.get('error')}")

        if report["failed"] > 0:
            raise AssertionError(f"Unit test suite had {report['failed']} failure(s)")

        # ---------------------------------------------------------
        # PHASE 2: End-to-End UI & Security Tests (index.html)
        # ---------------------------------------------------------
        print("\n=== Phase 2: End-to-End UI & Security Tests ===")
        cdp.events.clear()
        cdp.call("Page.navigate", {"url": f"http://127.0.0.1:{http_port}/index.html"})
        cdp.wait_for("document.querySelectorAll('.sample-card').length === 2", timeout_s=10)

        e2e_results = []

        def e2e(name, fn):
            fn()
            e2e_results.append(name)
            print(f"  [PASS] {name}")

        def test_landing():
            title = cdp.eval_js("document.title")
            assert "TraceVeil" in title
            hidden_warn = cdp.eval_js("document.getElementById('file-protocol-warning').classList.contains('hidden')")
            assert hidden_warn is True, "file:// warning should be hidden on http://"
            if screenshot_dir:
                cdp.screenshot(os.path.join(screenshot_dir, "01-landing.png"))

        e2e("Landing view renders cleanly with sample traces", test_landing)

        def test_load_sample_and_waterfall():
            cdp.eval_js("document.querySelector('[data-sample=\"checkoutOutage\"]').click()")
            cdp.wait_for("document.querySelectorAll('#waterfall-tbody tr').length === 10")
            req_kpi = cdp.eval_js("document.getElementById('kpi-requests').textContent")
            err_kpi = cdp.eval_js("document.getElementById('kpi-errors').textContent")
            sec_kpi = int(cdp.eval_js("document.getElementById('kpi-secrets').textContent"))
            assert req_kpi == "10", f"expected 10 reqs, got {req_kpi}"
            assert err_kpi == "2", f"expected 2 errors, got {err_kpi}"
            assert sec_kpi >= 25, f"expected >=25 secrets, got {sec_kpi}"
            # Select entry #7 (502 Bad Gateway checkout/charge)
            cdp.eval_js("document.querySelector('#waterfall-tbody tr[data-index=\"6\"]').click()")
            insp_status = cdp.eval_js("document.getElementById('insp-status').textContent")
            assert "502" in insp_status, f"expected 502 in inspector, got {insp_status}"
            if screenshot_dir:
                cdp.screenshot(os.path.join(screenshot_dir, "02-waterfall.png"))

        e2e("Loading sample populates KPIs, waterfall, and request inspector", test_load_sample_and_waterfall)

        def test_filtering_and_sanitized_preview():
            # Filter by 5xx
            cdp.eval_js("document.querySelector('.status-pills .pill[data-status=\"5xx\"]').click()")
            rows = cdp.eval_js("document.querySelectorAll('#waterfall-tbody tr').length")
            assert rows == 1, f"expected 1 5xx row, got {rows}"

            # Reset to All
            cdp.eval_js("document.querySelector('.status-pills .pill[data-status=\"all\"]').click()")
            assert cdp.eval_js("document.querySelectorAll('#waterfall-tbody tr').length") == 10

            # Toggle Sanitized Preview and check Payload tab on login entry (#4, index 3)
            cdp.eval_js("document.getElementById('mode-sanitized-btn').click()")
            cdp.eval_js("document.querySelector('#waterfall-tbody tr[data-index=\"3\"]').click()")
            cdp.eval_js("document.querySelector('[data-insptab=\"payload\"]').click()")
            body_text = cdp.eval_js("document.getElementById('inspector-body').textContent")
            assert "Sup3rSecret!Password2026" not in body_text, "Password leaked in sanitized preview!"
            assert "[CREDENTIAL:" in body_text, "Expected pseudonymized credential tag in sanitized preview"

        e2e("Status filtering and live Sanitized Preview work accurately", test_filtering_and_sanitized_preview)

        def test_privacy_studio():
            cdp.eval_js("document.querySelector('.nav-tab[data-view=\"privacy\"]').click()")
            cdp.wait_for("!document.getElementById('panel-privacy').classList.contains('hidden')")
            diff_cards = cdp.eval_js("document.querySelectorAll('#privacy-results-body .diff-card').length")
            assert diff_cards >= 20, f"expected >=20 diff cards, got {diff_cards}"
            if screenshot_dir:
                cdp.screenshot(os.path.join(screenshot_dir, "03-privacy.png"))

            # Switch to Mask mode and verify salt panel hides and [REDACTED: appears
            cdp.eval_js("document.querySelector('input[name=\"redact-mode\"][value=\"mask\"]').click()")
            salt_hidden = cdp.eval_js("document.getElementById('salt-config-block').classList.contains('hidden')")
            assert salt_hidden is True, "Salt config should hide in Mask mode"
            first_after = cdp.eval_js("document.querySelector('#privacy-results-body .diff-after').textContent")
            assert "[REDACTED:" in first_after, f"Expected [REDACTED: in mask mode, got {first_after}"

            # Test invalid regex feedback
            cdp.eval_js("""
                (() => {
                    const ta = document.getElementById('custom-patterns-input');
                    ta.value = '[invalid-regex';
                    ta.dispatchEvent(new Event('input', { bubbles: true }));
                })()
            """)
            err_hidden = cdp.eval_js("document.getElementById('custom-pattern-errors').classList.contains('hidden')")
            assert err_hidden is False, "Invalid custom regex should display error banner"
            # Clear invalid regex
            cdp.eval_js("""
                (() => {
                    const ta = document.getElementById('custom-patterns-input');
                    ta.value = '';
                    ta.dispatchEvent(new Event('input', { bubbles: true }));
                })()
            """)

        e2e("Privacy & Sanitizer tab updates live diffs, redaction modes, and regex validation", test_privacy_studio)

        def test_diagnostics_and_markdown():
            cdp.eval_js("document.querySelector('.nav-tab[data-view=\"diagnostics\"]').click()")
            cdp.wait_for("!document.getElementById('panel-diagnostics').classList.contains('hidden')")
            issues_count = cdp.eval_js("document.querySelectorAll('#diag-issues-list .issue-item').length")
            assert issues_count >= 5, f"expected >=5 diagnostics issues, got {issues_count}"
            md_text = cdp.eval_js("document.getElementById('diag-markdown-preview').textContent")
            assert "# HTTP Trace Incident Report" in md_text
            assert "Sup3rSecret!Password2026" not in md_text
            assert "nv_query_secret_98412" not in md_text
            if screenshot_dir:
                cdp.screenshot(os.path.join(screenshot_dir, "04-diagnostics.png"))

            # Click first diagnostic issue -> jumps back to Waterfall
            cdp.eval_js("document.querySelector('#diag-issues-list .issue-item').click()")
            wf_visible = cdp.eval_js("!document.getElementById('panel-waterfall').classList.contains('hidden')")
            assert wf_visible is True, "Clicking diagnostic issue should jump to Waterfall view"

        e2e("Diagnostics audit, safe Markdown report, and jump-to-request work", test_diagnostics_and_markdown)

        def test_xss_resilience():
            # Return to landing, paste malicious HAR payload, inspect headers & payload
            cdp.eval_js("document.getElementById('load-new-btn').click()")
            cdp.eval_js("document.getElementById('toggle-paste-btn').click()")
            malicious_har = {
                "log": {
                    "version": "1.2",
                    "entries": [
                        {
                            "startedDateTime": "2026-12-22T12:00:00.000Z",
                            "time": 12,
                            "request": {
                                "method": "GET",
                                "url": "https://evil.example/<img src=x onerror=window.__XSS=1>",
                                "headers": [
                                    {"name": "X-Test", "value": "<script>window.__XSS=2</script>"}
                                ],
                                "queryString": [],
                                "cookies": [],
                            },
                            "response": {
                                "status": 200,
                                "statusText": "OK",
                                "headers": [],
                                "cookies": [],
                                "content": {
                                    "size": 40,
                                    "mimeType": "text/html",
                                    "text": "<img src=x onerror=\"window.__XSS=3\">",
                                },
                            },
                            "timings": {"wait": 12},
                        }
                    ],
                }
            }
            payload_js = json.dumps(json.dumps(malicious_har))
            cdp.eval_js(f"""
                (() => {{
                    document.getElementById('paste-textarea').value = {payload_js};
                    document.getElementById('parse-paste-btn').click();
                }})()
            """)
            cdp.wait_for("document.querySelectorAll('#waterfall-tbody tr').length === 1")
            cdp.eval_js("document.querySelector('[data-insptab=\"payload\"]').click()")
            xss_flag = cdp.eval_js("Boolean(window.__XSS)")
            assert xss_flag is False, "XSS executed from untrusted HAR content!"

        e2e("Untrusted HAR content with HTML/script payloads is safely escaped (no XSS)", test_xss_resilience)

        def test_theme_and_mobile():
            cdp.eval_js("document.getElementById('load-new-btn').click()")
            cdp.eval_js("document.querySelector('[data-sample=\"oauthGraphql\"]').click()")
            cdp.wait_for("document.querySelectorAll('#waterfall-tbody tr').length === 6")
            cdp.eval_js("document.getElementById('theme-toggle-btn').click()")
            theme = cdp.eval_js("document.documentElement.getAttribute('data-theme')")
            assert theme == "light", f"expected light theme, got {theme}"

            cdp.call("Emulation.setDeviceMetricsOverride", {
                "width": 390,
                "height": 844,
                "deviceScaleFactor": 2,
                "mobile": True,
            })
            time.sleep(0.2)
            # Check no excessive horizontal overflow on mobile body
            overflow = cdp.eval_js("document.documentElement.scrollWidth - window.innerWidth")
            assert overflow <= 4, f"Mobile viewport horizontal overflow detected: {overflow}px"
            if screenshot_dir:
                cdp.screenshot(os.path.join(screenshot_dir, "05-mobile-light.png"))

        e2e("Light theme and 390px mobile responsive layout render with zero overflow", test_theme_and_mobile)

        # Check for any uncaught runtime exceptions recorded in CDP events
        exceptions = [
            e for e in cdp.events
            if e.get("method") == "Runtime.exceptionThrown"
        ]
        if exceptions:
            raise AssertionError(f"Uncaught browser exceptions detected: {exceptions}")

        console_errors = [
            e for e in cdp.events
            if e.get("method") == "Runtime.consoleAPICalled"
            and e.get("params", {}).get("type") == "error"
        ]
        if console_errors:
            raise AssertionError(f"Browser console errors detected: {console_errors}")

        print(f"\nALL PASSED: {report['passed']} unit/integration tests + {len(e2e_results)} E2E tests (0 console/runtime errors).")
    finally:
        if cdp:
            cdp.close()
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        server.shutdown()
        shutil.rmtree(user_data_dir, ignore_errors=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run TraceVeil browser test suite")
    parser.add_argument("--screenshot-dir", default=None, help="Optional directory to save QA screenshots")
    args = parser.parse_args()
    run_suite(args.screenshot_dir)
