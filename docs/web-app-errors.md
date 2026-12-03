# Web App Issues That Block a Mobile App — Resolution Status

> **Superseded backend (2026-12-03).** The standard-library server in `web/server.py` that
> this log describes was replaced by the FastAPI backend in `src/veritas/api/`; `web/server.py`
> now only launches it. Flags such as `--lan`, `VERITAS_LAN` and the `_send_cors_headers`
> handler no longer exist — see README §1 and `docs/mobile-and-docker-deployment.md` for the
> current auth, CORS, SSRF and rate-limit behaviour. The issue list is kept as a record.

Scope: `web/` (`server.py`, `scanner.py`, `app.js`, `index.html`, `styles.css`), plus PWA assets (`manifest.webmanifest`, `sw.js`, `icon.svg`), and deployment assets (`docker/Dockerfile.web`, `docker/docker-compose.yml`, `docs/mobile-and-docker-deployment.md`).

All 17 issues below have code addressing them. Tests: `tests/test_web.py` and `tests/test_web_improvements.py`. Corrections made during the 2026-12-03 audit are marked **[Audit]**.

---

## Blockers (Resolved)

1. **Server only listens on loopback (`127.0.0.1`) — [RESOLVED]**
   - **Resolution:** 
     - Added `--lan` flag and `--host` parameter to `web/server.py`.
     - Added support for environment variables `VERITAS_HOST`, `VERITAS_PORT`, `VERITAS_LAN`.
     - Automatically discovers primary LAN IP via socket probe and prints clean mobile access URLs in the terminal startup banner.
     - Preserved `127.0.0.1` as the default desktop bind when `--lan` is omitted.
     - Created client-side API configuration modal (`#apiSettingsModal`) in `web/index.html` and `web/app.js` allowing custom backend base URLs.

2. **Same-origin only, no CORS (deliberate) — [RESOLVED]**
   - **Resolution:**
     - Implemented `_send_cors_headers()` and `do_OPTIONS` in `web/server.py`.
     - **[Audit]** The first version sent `Access-Control-Allow-Origin: *` even on a keyless loopback server, letting any web page drive the scanner. Now: no CORS header unless the request's origin is allowed — any origin once an API key is set, otherwise only the bundled Android app (`https://appassets.androidplatform.net`); `--cors-origins` overrides.
     - Returns HTTP 204 for preflight with `Methods: GET, POST, DELETE, OPTIONS`, `Headers: Content-Type, Authorization, X-API-Key, Accept`, `Max-Age: 86400`.
     - Added universal client API fetcher `apiFetch(path, options)` in `web/app.js` prepending `state.apiBaseUrl` and attaching authentication credentials.

3. **No authentication on any API — [RESOLVED]**
   - **Resolution:**
     - Added `--api-key` flag and `VERITAS_API_KEY` environment variable in `web/server.py`.
     - Implemented `_is_authenticated` and `_require_auth` verifying Bearer tokens, `X-API-Key` headers, or query tokens.
     - Implemented per-IP token bucket rate limiting (20 requests/minute per client IP for scan actions).
     - Implemented SSRF prevention `_validate_target_safety`: always blocks link-local / cloud metadata (`169.254.0.0/16`); blocks private RFC1918 ranges unless the server runs in `--lan` mode or the request sets `allow_private`; loopback and `*.internal.test` are allowed. (There is no `--allow-internal` flag.)
     - **[Audit]** Hostnames were not resolved, so a name pointing at `169.254.169.254` bypassed the check. Every resolved address is now checked. A DNS answer that changes between the check and the scan is still not covered.
     - Rate limiting is a 60 s sliding window (`_check_rate_limit`, 20 scans/minute per IP), not a token bucket.

4. **Hardcoded demo data and fake IPs — [RESOLVED]**
   - **Resolution:**
     - Added `isDemo: true` to `benign_server` and `malicious_c2` in `DEFAULT_SEED_SERVERS` (`web/app.js`).
     - Display distinct badges: `<span class="demo-badge">LAB TESTBED DEMO</span>` for seed testbeds vs `<span class="live-badge">LIVE VERIFIED AUDIT</span>` for authentic over-the-wire audits.
     - Added `#btnToggleLabFilter` button enabling users to toggle between viewing all nodes or filtering for live audits only.
     - Updated hero panel to explicitly state when telemetry is from a simulated sandbox vs a live probe.

5. **Scan target IP falls back to `127.0.0.1` — [RESOLVED]**
   - **Resolution:**
     - In `web/scanner.py`, when DNS fails to resolve any address, the scan immediately aborts with `status="info"` for dependent tests, sets `security_score=0`, `posture_verdict="UNRESOLVED / UNREACHABLE"`, and `traffic_class="unreachable"`.
     - `_ingest_to_twin_db` skips recording loopback `127.0.0.1` for unresolvable external targets.
     - In `web/app.js` (`transformReportToServer`), displays `'Unresolved (DNS Failed)'` instead of defaulting to `127.0.0.1`.

---

## High: Reliability & Safety (Resolved)

6. **TLS verification disabled in scanner — [RESOLVED]**
   - **Resolution:**
     - In `web/scanner.py` (`_test_tls`), configured strict CA certificate verification using `ssl.create_default_context()`.
     - In the event of `ssl.SSLCertVerificationError`, logs a failed test (`TEST-TLS-CERT`) with a -25 score penalty.
     - Secondary unverified probes are strictly relegated to diagnostic telemetry extraction rather than passing the test.
     - `_test_http_security` verifies TLS by default.
     - `_probe_live_verification` in `web/server.py` verifies certificates by default unless probing loopback.

7. **Blocking sockets/timeouts too short for mobile networks — [RESOLVED]**
   - **Resolution:**
     - Increased default socket timeouts to 5.0s and path probes to 3.0s in `web/scanner.py`.
     - Implemented concurrency limiter (`asyncio.Semaphore(4)`) for path probing.
     - Added asynchronous job mode in `web/server.py`: `POST /api/scan {"async": true}` launches background daemon thread and returns `job_id`.
     - Added polling endpoint `GET /api/scan/jobs/<job_id>`.
     - In `web/app.js`, `performLiveScan` polls job progress and drives an animated progress bar (`#scanProgressContainer`).

8. **Scan history stored only in `localStorage` + local SQLite — [RESOLVED]**
   - **Resolution:**
     - Added `GET /api/scans/history`, `POST /api/scans/history`, and authenticated `DELETE /api/scans/history` in `web/server.py`.
     - In `web/app.js`, `loadPersistentHistoryFromBackend` synchronizes server-side persistent audits into local state on application startup.
     - Clear history deletes both local client storage and sends authenticated `DELETE` to the backend.

9. **Broad `except Exception` swallows failures — [RESOLVED]**
   - **Resolution:**
     - In `web/scanner.py`, replaced silent exception suppression with explicit error categorisation.
     - Tests that encounter timeouts or connection drops are assigned `status="errored"` and counted in `vuln_counts["errored"]`.
     - Errored tests are excluded from unfair score deductions and trigger `incomplete_evaluation = True`.
     - In `web/app.js`, errored tests render with an amber `⚠️ ERRORED / TIMEOUT` badge and clear diagnostic guidance.

10. **Score is binary-classed from threshold only — [RESOLVED]**
    - **Resolution:**
      - Replaced binary classification with multi-state traffic classification: `benign`, `suspicious`, `malicious`, `unreachable`, `incomplete`.
      - Accounts for measured entropy, request/response ratios, periodic timing jitter, and errored probes.
      - Rendered in UI as responsive traffic badges (`traffic-benign`, `traffic-suspicious`, etc.).

---

## Medium: Mobile UX & Robustness (Resolved)

11. **No PWA files — [RESOLVED]**
    - **Resolution:**
      - Created `web/manifest.webmanifest` with standalone display mode, background/theme colors, and application icons.
      - Created vector icon `web/icon.svg`.
      - Implemented `web/sw.js` with static cache-first strategy, network-first strategy for `/api/`, offline JSON fallback, and push notification listener.
      - Registered service worker in `web/app.js` and linked manifest in `web/index.html`.
      - **Native Android App:** Generated full Android Studio project (`android/`) with offline bundled assets via `WebViewAssetLoader`.
      - **[Audit]** The bundled `app.js`/`styles.css` were a slimmer separate build that drove only 25 of the 195 elements in the bundled `index.html`. The bundle now copies `web/` verbatim, and `test_android_bundle_matches_web_app` fails if it drifts. The Gradle wrapper (`gradlew`, `gradle-wrapper.jar`) is not in the repo and the app has not been built in CI.

12. **Layout is not verified for small screens — [RESOLVED]**
    - **Resolution:**
      - In `web/styles.css`, added universal touch targets (minimum 44px height and width on all interactive buttons, inputs, tabs, and modal triggers).
      - Added responsive media queries for screens `<= 960px`, `<= 768px`, and `<= 420px/360px`.
      - Converted multi-column card grids, hero panels, and split inspection tables into single-column responsive views on mobile.
      - **Native Android App:** Implemented Material Design 3 layout in `MainActivity.kt` with `SwipeRefreshLayout`, system navigation back-handling, and dynamic progress bar.

13. **Heavy `innerHTML` rendering & XSS vulnerability — [RESOLVED]**
    - **Resolution:**
      - Audited all string interpolations in `web/app.js`.
      - Ensured that all dynamic values (hostnames, IP strings, server banners, test names, categories, observed metrics, diagnostic notes) are passed through the `esc()` sanitizer.
      - **Native Android App:** Implemented secure typed `@JavascriptInterface` bridge (`VeritasAndroidBridge.kt`) with strict external URL intent filtering.

14. **No push notifications or background scans — [RESOLVED]**
    - **Resolution:**
      - Added `POST /api/notifications/subscribe` in `web/server.py`.
      - Added push event listener in `web/sw.js`.
      - Added native Web Notification toggle (`#btnToggleNotifications`) in `web/app.js`.
      - `sendClientNotification` automatically dispatches system notifications when audit jobs complete or encounter errors.
      - **Native Android App:** Created dedicated notification channels (`veritas_alerts_channel` for critical tripwires and `veritas_scans_channel` for scan completions) with Android 13+ runtime permission request (`NotificationHelper.kt`).

15. **No error/offline screen & storage quota handling — [RESOLVED]**
    - **Resolution:**
      - Added `#offlineBanner` in `web/index.html` with **API Config** and **Reconnect** buttons.
      - Window listens to `online` and `offline` events to toggle connectivity banners.
      - Implemented safe storage layer (`safeStorageGet`, `safeStorageSet`, `safeStorageRemove`) in `web/app.js` that catches `QuotaExceededError` / storage restrictions and falls back to in-memory session persistence with user toast notifications.
      - **Native Android App:** Implemented cyber offline view with retry probe, offline demo fallback, server configuration dialog (presets for `10.0.2.2:8000` emulator and `127.0.0.1:8000`), and `NetworkConnectivityMonitor.kt`.

16. **Ethics/consent notice is only in the README — [RESOLVED]**
    - **Resolution:**
      - Created `#ethicsConsentModal` in `web/index.html` requiring user acknowledgment before auditing external hosts.
      - In `web/app.js`, `checkEthicsConsent` intercepts scans of non-internal targets and halts execution until the user accepts the authorization terms.
      - Consent state is saved persistently in `safeStorage`.

17. **Research modules not packaged & Docker missing — [RESOLVED]**
    - **Resolution:**
      - Created `docker/Dockerfile.web` containerizing the web server with Python 3.11-slim, pre-installed research dependencies, and automated healthcheck.
      - Updated `docker/docker-compose.yml` to define the `web` service alongside `testbed` on `veritas-net` with port 8000 exposed.
      - Wrote comprehensive deployment documentation in `docs/mobile-and-docker-deployment.md`.
