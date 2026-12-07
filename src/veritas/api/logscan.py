"""Find attacks in a web server access log, and say why each line is suspicious.

Reads the Common / Combined Log Format that Nginx, Apache and most hosts write:

    203.0.113.7 - - [07/Dec/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"

Each request is checked against plain, readable rules (no model): known attack strings in the URL,
known attack tools in the user agent, probes for secret files, and per-address patterns such as
repeated failed logins. Rules, not learning, so every finding can be explained in one sentence.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import unquote_plus

LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

#: (category, severity, plain explanation, pattern over the decoded URL)
URL_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    # Most severe first: a request is filed under the first rule it matches.
    ("Command injection", "critical", "The address tries to run operating-system commands on your server.",
     re.compile(r";\s*(wget|curl|bash|sh|nc|cat)\b|\|\s*(sh|bash)\b|\$\(|`[^`]+`|cmd=|exec=", re.I)),
    ("SQL injection", "high", "The address contains database commands, trying to make your database return or change data.",
     re.compile(r"union\s+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b|information_schema|sleep\(\d+\)|benchmark\(|;\s*drop\s+table", re.I)),
    ("Cross-site scripting", "high", "The address carries JavaScript, trying to make your page run the attacker's code in visitors' browsers.",
     re.compile(r"<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*svg[^>]*on\w+\s*=|alert\(", re.I)),
    ("Path traversal", "high", "The address uses ../ to climb out of the website folder and read system files.",
     re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini", re.I)),
    ("Secret file probe", "medium", "Someone asked for a file that holds passwords, keys or source code.",
     re.compile(r"/\.env\b|/\.git/|/\.aws/|wp-config\.php|/config\.php\.bak|/id_rsa|/\.htpasswd|/\.DS_Store", re.I)),
    ("Admin page probe", "low", "Someone looked for common admin or database pages, usually to try default passwords.",
     re.compile(r"/phpmyadmin|/wp-login\.php|/wp-admin|/administrator/|/manager/html|/actuator|/server-status", re.I)),
]

TOOL_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|acunetix|nessus|hydra|feroxbuster|ffuf", re.I)
LOGIN_PATH = re.compile(r"login|signin|auth|wp-login", re.I)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def analyse(text: str, max_findings: int = 300) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    per_ip: Counter[str] = Counter()
    failed_logins: dict[str, int] = defaultdict(int)
    per_ip_minute: Counter[tuple[str, str]] = Counter()
    parsed = 0
    lines = text.splitlines()

    for n, raw in enumerate(lines, start=1):
        m = LINE.match(raw.strip())
        if not m:
            continue
        parsed += 1
        ip, path, status = m["ip"], m["path"], int(m["status"])
        ua = m["ua"] or ""
        per_ip[ip] += 1
        per_ip_minute[(ip, m["time"][:17])] += 1  # dd/Mon/yyyy:HH:MM
        decoded = unquote_plus(unquote_plus(path))
        for category, severity, why, rule in URL_RULES:
            if rule.search(decoded):
                findings.append({"line": n, "ip": ip, "request": f'{m["method"]} {path}'[:300], "status": status,
                                 "category": category, "severity": severity, "why": why,
                                 "blocked": status in (400, 401, 403, 404, 405, 406, 444)})
                break
        if TOOL_UA.search(ua):
            findings.append({"line": n, "ip": ip, "request": f'{m["method"]} {path}'[:300], "status": status,
                             "category": "Attack tool", "severity": "medium",
                             "why": f"The request came from a known hacking tool ({TOOL_UA.search(ua).group(0)}).",
                             "blocked": status >= 400})
        if m["method"] == "POST" and LOGIN_PATH.search(path) and status in (401, 403):
            failed_logins[ip] += 1

    for ip, count in failed_logins.items():
        if count >= 5:
            findings.append({"line": None, "ip": ip, "request": f"{count} failed logins", "status": None,
                             "category": "Password guessing", "severity": "high",
                             "why": f"This address failed to log in {count} times, which looks like someone guessing passwords.",
                             "blocked": False})
    for (ip, minute), count in per_ip_minute.items():
        if count >= 120:
            findings.append({"line": None, "ip": ip, "request": f"{count} requests in one minute ({minute})", "status": None,
                             "category": "Request flood", "severity": "medium",
                             "why": f"This address sent {count} requests in a single minute, far more than a person can.",
                             "blocked": False})

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["line"] or 0))
    by_category = Counter(f["category"] for f in findings)
    attackers = Counter(f["ip"] for f in findings)
    return {
        "kind": "access_log",
        "lines": len(lines),
        "requests": parsed,
        "unreadable_lines": len([l for l in lines if l.strip()]) - parsed,
        "findings_total": len(findings),
        "findings": findings[:max_findings],
        "by_category": dict(by_category.most_common()),
        "by_severity": dict(Counter(f["severity"] for f in findings)),
        "top_attackers": [{"ip": ip, "findings": c, "requests": per_ip[ip]} for ip, c in attackers.most_common(10)],
        "clean_requests": parsed - len({f["line"] for f in findings if f["line"]}),
    }
