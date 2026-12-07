"""Step-by-step fix guides for every scanner check, written for someone who has never done it.

Each guide says what the problem means, then gives numbered steps per platform. A step is a
sentence, optionally with a code block the reader copies exactly. Every platform's steps end with
deploying and re-scanning, so the reader can see the fix worked.

The header values are chosen to be safe to paste into any site: the Content-Security-Policy below
restricts framing, plugins and base URLs but not scripts or styles, so it cannot break a site's own
JavaScript. A stricter policy is a later, site-specific step.
"""

from __future__ import annotations

from typing import Any

HEADERS = {
    "TEST-HSTS": ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    "TEST-CSP": ("Content-Security-Policy", "frame-ancestors 'self'; object-src 'none'; base-uri 'self'"),
    "TEST-XFO": ("X-Frame-Options", "SAMEORIGIN"),
    "TEST-XCTO": ("X-Content-Type-Options", "nosniff"),
}

#: All four headers at once: one paste fixes every header check.
ALL_HEADERS = [HEADERS[k] for k in ("TEST-HSTS", "TEST-CSP", "TEST-XFO", "TEST-XCTO")]


def step(text: str, code: str | None = None) -> dict[str, Any]:
    return {"text": text, "code": code} if code else {"text": text}


def _deploy(platform_hint: str) -> list[dict[str, Any]]:
    return [
        step("Save the file (Ctrl+S)."),
        step(
            "Send the change to your host. Open a terminal in your project folder (in VS Code: Terminal → New Terminal) and run these three lines one by one:",
            'git add .\ngit commit -m "Add security headers"\ngit push',
        ),
        step(f"Wait for the new version to go live. {platform_hint}"),
        step("Come back to Veritas and press Re-scan. The fixed checks turn green and your score goes up."),
    ]


def _header_lines(style: str) -> str:
    if style == "fastapi":
        return "\n".join(f'response.headers["{n}"] = "{v}"' for n, v in ALL_HEADERS)
    if style == "express":
        return "\n".join(f"  res.setHeader('{n}', \"{v}\");" for n, v in ALL_HEADERS)
    if style == "netlify":
        return "/*\n" + "\n".join(f"  {n}: {v}" for n, v in ALL_HEADERS)
    if style == "vercel":
        rows = ",\n".join(f'        {{ "key": "{n}", "value": "{v}" }}' for n, v in ALL_HEADERS)
        return '{\n  "headers": [\n    {\n      "source": "/(.*)",\n      "headers": [\n' + rows + "\n      ]\n    }\n  ]\n}"
    if style == "nginx":
        return "\n".join(f'add_header {n} "{v}" always;' for n, v in ALL_HEADERS)
    if style == "apache":
        return "\n".join(f'Header always set {n} "{v}"' for n, v in ALL_HEADERS)
    raise ValueError(style)


def _headers_guide() -> dict[str, list[dict[str, Any]]]:
    """One set of steps per platform that adds all four security headers."""
    return {
        "FastAPI (Python)": [
            step("Open your project in VS Code and find the file that creates your app. It contains a line like `app = FastAPI(` (often `main.py` or `app/main.py`)."),
            step("Look for a function marked `@app.middleware(\"http\")`. If there is none, paste this whole block just below the line `app = FastAPI(...)`:",
                 '@app.middleware("http")\nasync def security_headers(request, call_next):\n    response = await call_next(request)\n'
                 + "\n".join(f'    response.headers["{n}"] = "{v}"' for n, v in ALL_HEADERS) + "\n    return response"),
            step("If you already have an `@app.middleware(\"http\")` function, do not add a second one. Instead, paste these lines inside it, just before its `return response` line, at the same indentation as the lines around them:",
                 _header_lines("fastapi")),
            *_deploy("On Render this takes about 2 minutes: open dashboard.render.com, click your service and wait until it says Live."),
        ],
        "Express (Node.js)": [
            step("Open your project in VS Code and find the file with `const app = express()` (often `server.js`, `index.js` or `app.js`)."),
            step("Paste this block right after the line `const app = express()`, before any `app.get(` or `app.use(express.static(` lines:",
                 "app.use((req, res, next) => {\n" + _header_lines("express") + "\n  next();\n});"),
            *_deploy("On Render, Railway or Heroku this takes 1 to 3 minutes; wait until the dashboard shows the new deploy as live."),
        ],
        "Netlify": [
            step("Open your project in VS Code and find the folder Netlify publishes. It is usually `dist`, `build` or `public`; for a Vite or React app, use the `public` folder so the file is copied into every build."),
            step("Inside that folder, create a new file named exactly `_headers` (underscore, no extension)."),
            step("Paste this into the file:", _header_lines("netlify")),
            *_deploy("Open app.netlify.com, click your site, then Deploys, and wait until the newest deploy says Published."),
        ],
        "Vercel": [
            step("Open your project in VS Code. In the top folder (next to `package.json`), look for a file named `vercel.json`."),
            step("If there is no `vercel.json`, create it and paste this whole block:", _header_lines("vercel")),
            step("If `vercel.json` already exists, add only the `\"headers\": [ ... ]` part to it, with a comma after the entry before it. Ask a teammate to check the commas if unsure: a missing comma breaks the deploy."),
            *_deploy("Open vercel.com/dashboard, click your project, and wait until the newest deployment says Ready."),
        ],
        "Cloudflare (no code)": [
            step("Sign in at dash.cloudflare.com and click your website's domain."),
            step("In the left menu open Rules, then Transform Rules, then the Modify Response Header tab."),
            step("Click Create rule. Name it `Security headers`. Under 'If incoming requests match', choose All incoming requests."),
            step("Under 'Then', click Set static and add these headers one at a time (Header name on the left, Value on the right):",
                 "\n".join(f"{n}: {v}" for n, v in ALL_HEADERS)),
            step("Click Deploy. Cloudflare applies it within a minute, with no code change and no redeploy."),
            step("Come back to Veritas and press Re-scan. The fixed checks turn green and your score goes up."),
        ],
        "Nginx": [
            step("Connect to your server (for example `ssh user@your-server`)."),
            step("Open your site's configuration file:", "sudo nano /etc/nginx/sites-available/default"),
            step("Inside the `server { ... }` block that has `listen 443`, paste these lines:", _header_lines("nginx")),
            step("Save with Ctrl+O, Enter, then exit with Ctrl+X."),
            step("Check the file has no mistakes, then reload Nginx:", "sudo nginx -t\nsudo systemctl reload nginx"),
            step("Come back to Veritas and press Re-scan. The fixed checks turn green and your score goes up."),
        ],
        "Apache": [
            step("Connect to your server (for example `ssh user@your-server`)."),
            step("Turn on the headers module:", "sudo a2enmod headers"),
            step("Open your site's configuration file:", "sudo nano /etc/apache2/sites-available/000-default-le-ssl.conf"),
            step("Inside the `<VirtualHost *:443>` block, paste these lines:", _header_lines("apache")),
            step("Save with Ctrl+O, Enter, then exit with Ctrl+X."),
            step("Check the file and restart Apache:", "sudo apachectl configtest\nsudo systemctl reload apache2"),
            step("Come back to Veritas and press Re-scan. The fixed checks turn green and your score goes up."),
        ],
    }


_HEADER_WHY = {
    "TEST-HSTS": "Without this header, a visitor's browser may first connect over plain HTTP, where someone on the same Wi-Fi can read or change the page. The header tells browsers to always use the secure HTTPS version of your site.",
    "TEST-CSP": "This header limits what your pages may do: who may show your site inside their own page, and which plugins and base links are allowed. It blocks common tricks that make your site load attacker content.",
    "TEST-XFO": "Without this header, another website can show your site inside an invisible frame and trick visitors into clicking buttons on it (clickjacking).",
    "TEST-XCTO": "Without this header, a browser may guess a file's type and run an uploaded file as a script. `nosniff` stops the guessing.",
}

GUIDES: dict[str, dict[str, Any]] = {}

for _test, (_name, _value) in HEADERS.items():
    GUIDES[_test] = {
        "title": f"Add the {_name} header",
        "why": _HEADER_WHY[_test],
        "note": "The steps add all four security headers at once, so one change fixes every header check.",
        "platforms": _headers_guide(),
    }

GUIDES["TEST-HTTP"] = {
    "title": "Send every visitor to the HTTPS version",
    "why": "Your site answers on plain HTTP, which is unencrypted. Visitors who type your address without https:// are not protected.",
    "platforms": {
        "Render, Netlify or Vercel": [
            step("These hosts redirect HTTP to HTTPS automatically once your site has a certificate. Open your host's dashboard, open your site's Custom Domains (or Domains) page, and check that your domain shows a green Verified / Certificate issued mark."),
            step("If the domain shows an error, click Verify or Retry and wait 10 minutes."),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Cloudflare (no code)": [
            step("Sign in at dash.cloudflare.com and click your domain."),
            step("Open SSL/TLS, then Edge Certificates."),
            step("Switch Always Use HTTPS to On."),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Nginx": [
            step("Open your site's configuration file:", "sudo nano /etc/nginx/sites-available/default"),
            step("Add this block at the end of the file (replace example.com with your domain):",
                 "server {\n    listen 80;\n    server_name example.com www.example.com;\n    return 301 https://$host$request_uri;\n}"),
            step("Save (Ctrl+O, Enter, Ctrl+X), then check and reload:", "sudo nginx -t\nsudo systemctl reload nginx"),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Apache": [
            step("Turn on the rewrite module:", "sudo a2enmod rewrite"),
            step("Open the port 80 configuration:", "sudo nano /etc/apache2/sites-available/000-default.conf"),
            step("Inside `<VirtualHost *:80>`, add:", "RewriteEngine On\nRewriteRule ^(.*)$ https://%{HTTP_HOST}$1 [R=301,L]"),
            step("Save, then check and reload:", "sudo apachectl configtest\nsudo systemctl reload apache2"),
            step("Come back to Veritas and press Re-scan."),
        ],
    },
}

_TLS_STEPS = {
    "Render, Netlify or Vercel": [
        step("These hosts manage HTTPS certificates and TLS versions for you. Open your host's dashboard, go to your site's Custom Domains page and check the certificate is issued and valid."),
        step("If it says expired or failed, click Renew / Verify and wait 10 minutes."),
        step("Come back to Veritas and press Re-scan."),
    ],
    "Cloudflare (no code)": [
        step("Sign in at dash.cloudflare.com and click your domain."),
        step("Open SSL/TLS, then Overview, and set the mode to Full (strict)."),
        step("Open SSL/TLS, then Edge Certificates, and set Minimum TLS Version to TLS 1.2."),
        step("Come back to Veritas and press Re-scan."),
    ],
    "Nginx (with Let's Encrypt)": [
        step("Connect to your server and install a free certificate (replace example.com):",
             "sudo apt install certbot python3-certbot-nginx\nsudo certbot --nginx -d example.com -d www.example.com"),
        step("Open your site's configuration file:", "sudo nano /etc/nginx/sites-available/default"),
        step("Inside the `server` block with `listen 443`, make sure this line exists:", "ssl_protocols TLSv1.2 TLSv1.3;"),
        step("Save, then check and reload:", "sudo nginx -t\nsudo systemctl reload nginx"),
        step("Come back to Veritas and press Re-scan."),
    ],
}

GUIDES["TEST-TLS-VER"] = {
    "title": "Use modern encryption (TLS 1.2 or newer)",
    "why": "Your site allows an old encryption version with known weaknesses. Modern browsers use TLS 1.2 or 1.3; old versions only help attackers.",
    "platforms": _TLS_STEPS,
}
GUIDES["TEST-TLS-CERT"] = {
    "title": "Fix the HTTPS certificate",
    "why": "Your certificate is missing, expired or does not match the site name, so browsers show a security warning and visitors cannot trust the connection.",
    "platforms": _TLS_STEPS,
}

GUIDES["TEST-INFO-LEAK"] = {
    "title": "Hide your server's software version",
    "why": "Your server announces its exact software and version. Attackers use that to look up known security holes for that version.",
    "platforms": {
        "Nginx": [
            step("Open the main Nginx settings:", "sudo nano /etc/nginx/nginx.conf"),
            step("Inside the `http { ... }` block, add:", "server_tokens off;"),
            step("Save, then check and reload:", "sudo nginx -t\nsudo systemctl reload nginx"),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Apache": [
            step("Open the security settings:", "sudo nano /etc/apache2/conf-available/security.conf"),
            step("Set these two lines (change them if they already exist):", "ServerTokens Prod\nServerSignature Off"),
            step("Save, then reload:", "sudo systemctl reload apache2"),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Express (Node.js)": [
            step("Find the line `const app = express()` and add this line right after it:", "app.disable('x-powered-by');"),
            *_deploy("Wait until your host's dashboard shows the new deploy as live."),
        ],
        "PHP": [
            step("Open your `php.ini` file (ask your host where it is, or run `php --ini`)."),
            step("Find `expose_php` and set it to Off:", "expose_php = Off"),
            step("Restart your web server, then come back to Veritas and press Re-scan."),
        ],
    },
}

GUIDES["TEST-RECON-FUZZ"] = {
    "title": "Block access to secret files (.env, .git)",
    "why": "Files such as `.env` hold passwords and keys, and `.git` holds your whole source code. If anyone can download them, an attacker can take over your site.",
    "note": "Also change every password or key that was in an exposed file: assume it has already been copied.",
    "platforms": {
        "Any host (do this first)": [
            step("Make sure `.env` is never uploaded. In your project's top folder, open the file `.gitignore` (create it if missing) and add these lines:", ".env\n.env.*\n*.pem"),
            step("Remove the file from your repository without deleting it from your computer:", "git rm --cached .env\ngit commit -m \"Stop publishing .env\"\ngit push"),
            step("Change every password and key that was in `.env` on the services they belong to (database, email, payment, API dashboards)."),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Nginx": [
            step("Open your site's configuration file:", "sudo nano /etc/nginx/sites-available/default"),
            step("Inside the `server` block, add:", "location ~ /\\.(?!well-known) {\n    deny all;\n    return 404;\n}"),
            step("Save, then check and reload:", "sudo nginx -t\nsudo systemctl reload nginx"),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Apache": [
            step("In your site's top folder, open (or create) the file `.htaccess` and add:", "RedirectMatch 404 /\\.(?!well-known)"),
            step("Save it. Apache uses it straight away; come back to Veritas and press Re-scan."),
        ],
    },
}

GUIDES["TEST-PORT"] = {
    "title": "Close ports that should not be public",
    "why": "Your server accepts connections on a port that is usually private (for example a database). Anyone on the internet can try to log in to it.",
    "platforms": {
        "Linux server (ufw firewall)": [
            step("Connect to your server and allow only web traffic and SSH:", "sudo ufw allow 22\nsudo ufw allow 80\nsudo ufw allow 443"),
            step("Turn the firewall on (answer y):", "sudo ufw enable"),
            step("Check what is open now:", "sudo ufw status"),
            step("Come back to Veritas and press Re-scan."),
        ],
        "Cloud provider (AWS, Azure, Google Cloud)": [
            step("Open your provider's console and find your server's Security Group / Firewall rules."),
            step("Delete any inbound rule that opens the reported port to `0.0.0.0/0` (everyone). Keep 80 and 443 only."),
            step("Come back to Veritas and press Re-scan."),
        ],
    },
}

GUIDES["TEST-QUIC-H3"] = {
    "title": "Turn on HTTP/3 (optional speed-up)",
    "why": "Not a security problem. HTTP/3 makes your site load faster on mobile networks.",
    "platforms": {
        "Cloudflare (no code)": [
            step("Sign in at dash.cloudflare.com, click your domain, open Speed, then Optimization, then Protocol Optimization."),
            step("Switch HTTP/3 (with QUIC) to On."),
            step("Come back to Veritas and press Re-scan."),
        ],
    },
}


def guide_for(test_id: str) -> dict[str, Any] | None:
    return GUIDES.get(test_id)


def attach_guides(report: dict[str, Any]) -> dict[str, Any]:
    """Adds a `guide` to every check that did not pass, so the website and the app can show it."""
    for test in report.get("tests") or []:
        if test.get("status") in ("failed", "warning") and test.get("id") in GUIDES:
            test["guide"] = GUIDES[test["id"]]
    return report
