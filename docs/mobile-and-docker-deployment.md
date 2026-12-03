# Veritas Sentinel - Mobile, PWA & Containerized Deployment Guide

This guide describes how to run and deploy the **Veritas Sentinel Web Application** for:
1. **Local Area Network (LAN) & Mobile Access** (iOS Safari, Android Chrome)
2. **Progressive Web App (PWA) Offline & Standalone Mode**
3. **Containerized Deployment via Docker & Docker Compose**
4. **Secure Reverse Proxy Setup with HTTPS** (NGINX / Caddy)

---

## 1. Quick Start: LAN Mode for Mobile Phones

By default, `python web/server.py` binds to `127.0.0.1:8000` for security on shared machines. To allow phones, tablets, or other workstations on your Wi-Fi/LAN to connect:

```bash
# Start server in LAN mode (listens on 0.0.0.0 and prints your local IP)
python web/server.py --lan --port 8000
```

When started, the terminal prints an accessible address, for example:
```text
  📱 LAN / Mobile Access: http://192.168.1.150:8000
  💻 Desktop / Localhost: http://localhost:8000
```

On your mobile device connected to the same Wi-Fi, open Safari or Chrome and navigate to:
`http://192.168.1.150:8000`

---

## 2. API Key Authentication & Rate Limiting

To secure the server against unauthorized audits from other devices on your network:

```bash
# Require an API key for audit scans and sensitive operations
python web/server.py --lan --api-key my-secure-token-2026
```

Or configure via environment variables:
```bash
export VERITAS_LAN=1
export VERITAS_PORT=8000
export VERITAS_API_KEY=my-secure-token-2026
python web/server.py
```

### Configuring the Client on Mobile:
1. Open the Sentinel dashboard in your mobile browser.
2. If prompted with an authentication alert (HTTP 401), or by tapping the **⚙️ (Settings)** icon in the top header, the **Backend Connection & API Key** modal will open.
3. Enter your token into the **API Key / Access Token** field and tap **Save & Connect**.
4. The client will securely store the token in local storage and attach it to all subsequent audit requests via `Authorization: Bearer <token>` and `X-API-Key: <token>`.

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

Veritas includes ready-to-use Docker assets in `docker/`.

### Run Sentinel Web via Docker Compose:
```bash
# Build and run the web application
docker compose -f docker/docker-compose.yml up -d web

# Follow live container logs
docker compose -f docker/docker-compose.yml logs -f web
```

### Build and Run Standalone Docker Image:
```bash
# Build image
docker build -t veritas-sentinel -f docker/Dockerfile.web .

# Run container mapping port 8000
docker run -d \
  --name veritas-sentinel \
  -p 8000:8000 \
  -e VERITAS_LAN=1 \
  -e VERITAS_API_KEY=my-prod-secret \
  -v veritas-data:/app/data \
  veritas-sentinel
```

### Healthcheck:
The Dockerfile includes an automated healthcheck testing `http://localhost:8000/api/status`. Check status anytime with:
```bash
docker inspect --format='{{json .State.Health.Status}}' veritas-sentinel
```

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

| Component | Default Configuration | Configurable Via |
| :--- | :--- | :--- |
| **Listen Address** | `127.0.0.1` (loopback) | `--lan`, `--host <IP>`, `VERITAS_HOST` |
| **Port** | `8000` | `--port <PORT>`, `VERITAS_PORT` |
| **Authentication** | Optional (open on loopback) | `--api-key <TOKEN>`, `VERITAS_API_KEY` |
| **CORS** | Enabled for cross-origin | `_send_cors_headers()` / `OPTIONS` |
| **SSRF Protection** | Metadata service (169.254.x.x) & private subnets blocked | `--allow-internal` |
| **Rate Limiter** | 20 scans per minute per client IP | Built-in token bucket |
| **Audit Jobs** | Async background daemon + status polling | `POST /api/scan {"async": true}` |
| **Storage Fallback**| LocalStorage with safe memory fallback | Auto-fallback on quota limit |
| **Ethics Gate** | Mandatory consent modal on external targets | `safeStorage` consent flag |
