# Veritas Sentinel - Mobile, PWA & Containerized Deployment Guide

This guide describes how to run and deploy the **Veritas Sentinel Web Application** for:
1. **Local Area Network (LAN) & Mobile Access** (iOS Safari, Android Chrome)
2. **Progressive Web App (PWA) Offline & Standalone Mode**
3. **Containerized Deployment via Docker & Docker Compose**
4. **Secure Reverse Proxy Setup with HTTPS** (NGINX / Caddy)

---

## 1. Quick Start: LAN Mode for Mobile Phones

`veritas-api` (or `python web/server.py`, which launches it) binds to `127.0.0.1:8000` and, with no
API key, serves loopback clients only. To let a phone on your Wi-Fi connect, set a key and bind wide;
the server refuses to bind beyond loopback without one:

```bash
export VERITAS_API_KEY="$(openssl rand -hex 24)"
veritas-api --host 0.0.0.0 --port 8000
```

On the phone, open `http://<your-PC-LAN-IP>:8000`. The Android emulator reaches the host's loopback
server at `http://10.0.2.2:8000` without any of this.

---

## 2. API Key Authentication, Rate Limiting and the SSRF Guard

- With `VERITAS_API_KEY` set, every protected route needs the `X-API-Key` header. The monitor stream
  (`/api/monitor/stream`) also accepts `?token=` because browsers' EventSource cannot send headers.
- In the website, open **⚙️ Settings** and paste the key; it is sent as `X-API-Key` on every request.
- Scans are rate-limited per client (token bucket, 12/min on `/scan` and `/verify-fix`).
- Targets that resolve to private, loopback, link-local or metadata addresses are refused unless
  `VERITAS_ALLOW_PRIVATE_TARGETS=1` (lab networks you are authorised to test).
- CORS is off except for the bundled Android app's origin (`https://appassets.androidplatform.net`);
  list others in `VERITAS_CORS_ORIGINS`.

---

## 3. Progressive Web App (PWA) & Native App Mode

Veritas Sentinel conforms to modern PWA specifications:
- **Web App Manifest:** `manifest.webmanifest` declares standalone display, dark theme colors (`#040812`), and adaptive SVG vector icons.
- **Service Worker (`sw.js`):** Caches static assets (HTML, CSS, JS, SVG) for offline access and provides network-first fallback caching for previous audit history.
- **Web Notifications:** Scan completion alerts can be toggled via the **🔔** button in the header.

### Installing on iOS (iPhone / iPad):
1. Open the web app in **Safari**.
2. Tap the **Share** button (box with upward arrow).
3. Tap **Add to Home Screen**.
4. Veritas Sentinel will appear on your home screen as a standalone full-screen app.

### Installing on Android:
1. Open the web app in **Chrome**.
2. Tap the **three-dot menu** or the **Install App** banner.
3. Tap **Install**.

---

## 4. Containerized Deployment via Docker

```bash
export VERITAS_API_KEY="$(openssl rand -hex 24)"
docker compose -f docker/docker-compose.yml up --build api      # website + API on :8000
docker compose -f docker/docker-compose.yml logs -f api
```

Standalone image: `docker build -f docker/Dockerfile.api -t veritas-api .`, then
`docker run -p 8000:8000 -e VERITAS_API_KEY=... -v veritas-data:/app/data veritas-api`.
The image's healthcheck polls `/api/health`.

---

## 5. Production HTTPS Reverse Proxy (NGINX / Caddy)

*Note:* Service Workers and Web Notifications require a **secure context** (`https://` or `http://localhost`). When accessing over a public IP or custom domain, configure TLS termination via NGINX or Caddy.

### Caddy Example:
```caddy
sentinel.yourdomain.com {
    reverse_proxy localhost:8000
}
```

### NGINX Example:
```nginx
server {
    listen 443 ssl http2;
    server_name sentinel.yourdomain.com;

    ssl_certificate /etc/letsencrypt/live/sentinel.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sentinel.yourdomain.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

---

## 6. Architecture & Security Controls

| Component | Default | Configure with |
| :--- | :--- | :--- |
| **Listen address** | `127.0.0.1` | `veritas-api --host` (non-loopback needs `VERITAS_API_KEY`) |
| **Port** | `8000` | `--port` |
| **Authentication** | none; loopback clients only | `VERITAS_API_KEY` (`X-API-Key` header) |
| **CORS** | Android app origin only | `VERITAS_CORS_ORIGINS` |
| **SSRF guard** | private / loopback / link-local / metadata targets refused | `VERITAS_ALLOW_PRIVATE_TARGETS=1` |
| **Rate limits** | 12 scans/min, 30 analyses/min per client | built in |
| **Async scans** | `POST /api/scan {"async": true}` + `GET /api/scan/jobs/{id}` | — |
| **Agent LLM** | Ollama from `config/agent.yaml`, deterministic stand-in if unreachable | `VERITAS_AGENT_PROVIDER` |
| **Ethics gate** | consent modal before scanning external targets | — |
