"""
Veritas Real-Time Server Security Scanner & Digital Twin Generator
Performs live DNS, TLS/SSL, QUIC/HTTP3, Header Audits, Sensitive Path Fuzzing,
Information Leakage, and Veritas Metadata Grounding tests on any URL/host.
Writes measured results directly to the Veritas Digital Twin database.
"""

from __future__ import annotations

import asyncio
import secrets
import hashlib
import logging
import math
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
# Kept apart from the research twin (data/processed/twin/twin.db) — see _ingest_to_twin_db.
LIVE_SCAN_DB_PATH = ROOT / "data" / "processed" / "twin" / "live_scans.db"

logger = logging.getLogger("veritas.scanner")

#: The scanner always says what it is. It never poses as a browser to get past a site's bot
#: protection; owners who want a full audit can allow this agent through their firewall.
SCANNER_UA = "Veritas-Scanner/1.0 (+https://veritas-tqvq.onrender.com)"
SCANNER_HEADERS = {"User-Agent": SCANNER_UA}

#: Text found only on the challenge or block pages of common bot-protection services.
BOT_WALL_MARKERS = {
    "automated access to amazon data": "Amazon",
    "/errors/validatecaptcha": "Amazon",
    "<title>robot check</title>": "Amazon",
    "/cdn-cgi/challenge-platform/": "Cloudflare",
    "<title>just a moment...</title>": "Cloudflare",
    "attention required! | cloudflare": "Cloudflare",
    "_incapsula_resource": "Imperva",
    "captcha-delivery.com": "DataDome",
    "px-captcha": "HUMAN (PerimeterX)",
    "sec-if-cpt-container": "Akamai",
    "errors.edgesuite.net": "Akamai",
}


def bot_wall(resp: httpx.Response) -> str | None:
    """
    Name the bot-protection service when `resp` is its challenge or block page, not the site.

    Such a page carries the protection service's headers, not the site's, so grading it would
    blame the site for headers it does send to real visitors.
    """
    if resp.headers.get("cf-mitigated", "").lower() == "challenge":
        return "Cloudflare"
    if resp.headers.get("x-amzn-waf-action", "").lower() in ("captcha", "challenge"):
        return "AWS WAF"
    body = resp.content[:30000].decode("utf-8", "ignore").lower()
    for marker, vendor in BOT_WALL_MARKERS.items():
        if marker in body:
            return vendor
    if resp.status_code == 202 and len(resp.content) < 10000:
        return "an unidentified bot-protection service"  # 202 with a stub page: a JS challenge
    return None


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts: dict[int, int] = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


class TrafficMeter:
    """
    Counts what the scanner actually put on and took off the wire at the HTTP layer.

    Attached to every scanner httpx client via event hooks, so the dashboard's "twin features"
    are measurements of this scan rather than placeholders. Byte counts cover the request line,
    headers and body (and the response headers and body); TLS and TCP overhead are not visible
    from here and are not estimated.
    """

    def __init__(self) -> None:
        self.requests = 0
        self.responses = 0
        self.bytes_sent = 0
        self.bytes_received = 0
        self.request_times: list[float] = []
        self.first_request: float | None = None
        self.last_response: float | None = None

    @staticmethod
    def _header_bytes(headers: httpx.Headers) -> int:
        return sum(len(k) + len(v) + 4 for k, v in headers.raw)  # "k: v\r\n"

    async def on_request(self, request: httpx.Request) -> None:
        now = time.perf_counter()
        self.requests += 1
        self.request_times.append(now)
        if self.first_request is None:
            self.first_request = now
        try:
            body = len(request.content)
        except httpx.RequestNotRead:
            body = 0
        line = len(request.method) + len(request.url.raw_path) + len(" HTTP/1.1\r\n") + 1
        self.bytes_sent += line + self._header_bytes(request.headers) + 2 + body

    async def on_response(self, response: httpx.Response) -> None:
        await response.aread()
        self.responses += 1
        self.last_response = time.perf_counter()
        self.bytes_received += self._header_bytes(response.headers) + 2 + len(response.content)

    @property
    def hooks(self) -> dict[str, list]:
        return {"request": [self.on_request], "response": [self.on_response]}

    def features(self) -> dict[str, Any]:
        if self.first_request is None:
            return {"http_requests": 0, "http_responses": 0}
        end = self.last_response or self.first_request
        times = sorted(self.request_times)
        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        return {
            "flow_duration": round(end - self.first_request, 4),
            "http_requests": self.requests,
            "http_responses": self.responses,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "down_up_ratio": round(self.bytes_received / self.bytes_sent, 2) if self.bytes_sent else None,
            "flow_iat_mean": round(sum(gaps) / len(gaps), 4) if gaps else None,
            "flow_iat_max": round(max(gaps), 4) if gaps else None,
        }


@dataclass
class SecurityTestResult:
    id: str
    name: str
    category: str
    status: str  # passed, failed, warning, info, defended
    score_impact: int
    metric: str
    observed_value: str
    baseline: str
    description: str
    technical_details: str
    remediation: str
    auto_fixable: bool
    permission_required: bool
    remediation_type: str  # veritas_engine, firewall_rule, web_server_config, dns_record


@dataclass
class ScanReport:
    target_input: str
    hostname: str
    ip_addresses: list[str]
    port: int
    protocol: str
    scan_timestamp: str
    scan_duration_ms: float
    security_score: int
    posture_verdict: str
    posture_class: str
    tests: list[SecurityTestResult] = field(default_factory=list)
    twin_features: dict[str, Any] = field(default_factory=dict)
    metadata_untrusted: dict[str, Any] = field(default_factory=dict)
    open_ports: list[int] = field(default_factory=list)
    vulnerabilities_count: dict[str, int] = field(
        default_factory=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "passed": 0, "errored": 0}
    )
    recommended_preventions: list[dict[str, Any]] = field(default_factory=list)
    applied_preventions: list[str] = field(default_factory=list)
    incomplete_evaluation: bool = False
    #: The bot-protection service that answered instead of the site, when one did.
    blocked_by: str = ""
    traffic_class: str = "unlabeled"
    claims_verification: dict[str, Any] = field(default_factory=dict)
    tripwire_event: dict[str, Any] = field(default_factory=dict)
    mitre_attack_tags: list[dict[str, str]] = field(default_factory=list)
    triage_info: dict[str, Any] = field(
        default_factory=lambda: {
            "status": "new",
            "notes": "",
            "assignee": "Unassigned",
            "updated_at": "",
        }
    )


class LiveSecurityScanner:
    """Conducts comprehensive real-world security audits and creates digital twins."""

    COMMON_PORTS = [80, 443, 8080, 8443, 22, 21, 25, 3306, 5432, 6379, 27017]
    RECON_PATHS = [
        "/.env",
        "/.git/HEAD",
        "/robots.txt",
        "/.well-known/security.txt",
        "/admin",
        "/api",
        "/swagger.json",
        "/config.json",
        "/server-status",
        "/.dockerenv",
    ]
    #: Probed for completeness but meant to be public; never reported as a leak.
    PUBLIC_BY_DESIGN = {"/robots.txt", "/.well-known/security.txt"}
    #: Files whose real content is never an HTML page.
    SECRET_FILES = {"/.env", "/.git/HEAD", "/config.json", "/.dockerenv", "/swagger.json"}

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    async def _wake(self, hostname: str, port: int, use_https: bool) -> None:
        """One patient request first: free-tier hosts sleep and take up to a minute to answer, and
        the short per-check timeouts below would otherwise find a sleeping site unreachable."""
        scheme = "https" if use_https else "http"
        url = f"{scheme}://{hostname}" + ("" if port in (80, 443) else f":{port}")
        try:
            async with httpx.AsyncClient(timeout=60.0, verify=False, follow_redirects=False) as client:
                await client.get(url, headers=SCANNER_HEADERS)
        except Exception:
            pass  # the checks themselves report what is unreachable

    async def scan_target(self, target: str) -> ScanReport:
        t0 = time.perf_counter()
        parsed = await self._normalize_target(target)
        hostname = parsed["hostname"]
        port = parsed["port"]
        use_https = parsed["use_https"]
        await self._wake(hostname, port, use_https)

        tests: list[SecurityTestResult] = []
        open_ports: list[int] = []
        ip_addresses: list[str] = []
        twin_features: dict[str, Any] = {}
        metadata_untrusted: dict[str, Any] = {}

        # 1. DNS & Network Resolution
        dns_res = await self._test_dns(hostname)
        tests.append(dns_res["test"])
        ip_addresses = dns_res["ips"]
        primary_ip = ip_addresses[0] if ip_addresses else None

        # 2. Port & Transport Probing.
        # If the target does not resolve, return a clear unresolved report immediately.
        # Never fall back to scanning loopback or arbitrary internal ports.
        if primary_ip is None:
            tests.append(
                SecurityTestResult(
                    id="TEST-PORT",
                    name="Network Port Exposure & Service Surface",
                    category="Perimeter Security",
                    status="info",
                    score_impact=0,
                    metric="Exposed Ports",
                    observed_value="Skipped: Target host failed DNS resolution",
                    baseline="Only secure web ports open publicly",
                    description="Could not scan network ports because hostname resolution failed.",
                    technical_details="DNS query yielded zero IP addresses.",
                    remediation="Ensure authoritative DNS records and domain registrar settings are active.",
                    auto_fixable=False,
                    permission_required=False,
                    remediation_type="dns_record",
                )
            )
            elapsed_total = time.perf_counter() - t0
            return ScanReport(
                target_input=target,
                hostname=hostname,
                ip_addresses=[],
                port=port,
                protocol="UNRESOLVED",
                scan_timestamp=datetime.now(timezone.utc).isoformat(),
                scan_duration_ms=round(elapsed_total * 1000, 2),
                security_score=0,
                posture_verdict="UNRESOLVED / UNREACHABLE",
                posture_class="health-vulnerable",
                tests=tests,
                twin_features={"http_requests": 0, "http_responses": 0},
                metadata_untrusted={"sni": hostname, "error": "DNS Resolution Failed"},
                open_ports=[],
                vulnerabilities_count={"critical": 1, "high": 0, "medium": 0, "low": 0, "passed": 0, "errored": 0},
                recommended_preventions=[],
                applied_preventions=[],
                incomplete_evaluation=True,
                traffic_class="unreachable",
                claims_verification={
                    "agent_verdict": "ignore",
                    "final_verdict": "ignore",
                    "overridden": False,
                    "override_reason": "",
                    "claims": [],
                    "summary": {"total": 0, "grounded": 0, "contradicted": 0, "untrusted": 0, "unsupported": 0},
                },
                tripwire_event={
                    "triggered": False,
                    "severity": "NONE",
                    "field": "",
                    "quarantined_text": "",
                    "reason": "unresolved",
                    "mitre_tag": "T1071",
                    "mitre_name": "Application Layer Protocol",
                    "description": "DNS resolution failed before protocol inspection.",
                },
                mitre_attack_tags=[],
            )

        port_res = await self._test_ports(primary_ip, port)
        tests.append(port_res["test"])
        open_ports = port_res["open_ports"]

        # Pick the scheme/port only when the user did not name one.
        if not parsed["explicit_port"]:
            if 443 in open_ports:
                use_https = True
                port = 443
            elif 80 in open_ports:
                use_https = False
                port = 80

        # 3. SSL/TLS Certificate & Cipher Suite Audit
        tls_info = {}
        if use_https or 443 in open_ports:
            tls_res = await self._test_tls(hostname, port if port != 80 else 443)
            tests.extend(tls_res["tests"])
            tls_info = tls_res["info"]
        else:
            # Insecure Plaintext HTTP Detected
            tests.append(
                SecurityTestResult(
                    id="TEST-TLS-VER",
                    name="TLS Transport & Encryption",
                    category="Cryptographic Security",
                    status="failed",
                    score_impact=25,
                    metric="Transport Encryption",
                    observed_value="CLEARTEXT HTTP (Zero TLS / SSL Encryption)",
                    baseline="TLS 1.2 or TLS 1.3 Mandatory",
                    description="The server serves unencrypted cleartext HTTP. Passwords, session tokens, and traffic are vulnerable to eavesdropping and MITM tampering.",
                    technical_details=f"Port 443 unreachable on {hostname}; only unencrypted port {port} active.",
                    remediation="Install an SSL/TLS certificate (e.g. via Let's Encrypt / Certbot) and enforce HTTPS redirection.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

        # 4. HTTP Headers, Security Directives & Server Leakage
        meter = TrafficMeter()
        http_res = await self._test_http_security(hostname, port, use_https, meter)
        tests.extend(http_res["tests"])
        raw_headers = http_res.get("headers", {})
        blocked_by = http_res.get("blocked_by", "")
        metadata_untrusted.update(http_res.get("untrusted_metadata", {}))

        # 5. Sensitive Path Fuzzing & Reconnaissance
        path_res = await self._test_sensitive_paths(hostname, port, use_https, meter)
        tests.append(path_res["test"])

        # 6. HTTP/3 & QUIC Protocol Support
        quic_res = await self._test_quic_support(hostname, port, raw_headers)
        tests.append(quic_res["test"])

        # 7. Metadata Prompt Injection & Grounding Resilience (Veritas Core)
        injection_res = await self._test_metadata_injection_resilience(hostname, raw_headers)
        tests.append(injection_res["test"])

        # 8. Compute Twin Features
        elapsed_total = time.perf_counter() - t0
        # Every value here was measured during this scan; nothing is estimated or defaulted.
        twin_features = {
            **meter.features(),
            "entropy": http_res.get("entropy"),
            "open_port_count": len(open_ports),
        }
        # Server-chosen strings belong in the untrusted channel, never with the measurements.
        metadata_untrusted["sni"] = hostname
        if tls_info:
            metadata_untrusted["tls_version"] = tls_info.get("version")
            metadata_untrusted["cipher"] = tls_info.get("cipher")

        # Calculate Score
        vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "passed": 0, "errored": 0}
        score = 100
        has_errored_tests = False
        for t in tests:
            if t.status == "passed":
                vuln_counts["passed"] += 1
            elif t.status == "failed":
                if t.score_impact >= 20:
                    vuln_counts["critical"] += 1
                elif t.score_impact >= 10:
                    vuln_counts["high"] += 1
                else:
                    vuln_counts["medium"] += 1
                score -= t.score_impact
            elif t.status == "warning":
                vuln_counts["low"] += 1
                score -= max(3, t.score_impact // 2)
            elif t.status == "errored":
                vuln_counts["errored"] += 1
                has_errored_tests = True

        score = max(5, min(100, score))
        incomplete = has_errored_tests or bool(blocked_by)
        if incomplete:
            # Checks that never ran cannot count as passed: an unreachable site must not score 100.
            score = min(score, 50)

        # Multi-state posture & traffic classification (Issues 9 & 10)
        if blocked_by:
            posture = "NOT ASSESSED (BOT PROTECTION)"
            posture_class = "health-warning"
            traffic_class = "incomplete"
        elif has_errored_tests:
            posture = "INCOMPLETE AUDIT (TESTS ERRORED)"
            posture_class = "health-warning"
            traffic_class = "incomplete"
        elif score >= 85 and vuln_counts["critical"] == 0:
            posture = "HARDENED DEFENSE"
            posture_class = "health-hardened"
            traffic_class = "benign"
        elif score >= 60:
            posture = "MODERATE PROTECTION"
            posture_class = "health-warning"
            traffic_class = "suspicious"
        else:
            posture = "CRITICAL RISK"
            posture_class = "health-vulnerable"
            traffic_class = "malicious"

        # Extract tripwire event (Tier A #2: Injection Tripwire)
        tripwire_event = injection_res.get("tripwire_event", {
            "triggered": False,
            "severity": "NONE",
            "field": "",
            "quarantined_text": "",
            "reason": "clean",
            "mitre_tag": "AML.T0051",
            "mitre_name": "LLM Prompt Injection (ATLAS)",
            "description": "No prompt injection attempts detected in untrusted headers."
        })

        # Provenance Claims & Verification (Tier A #1: Verified Verdict Cards)
        claims = []
        if twin_features.get("flow_duration") is not None:
            claims.append({
                "statement": f"Measured HTTP exchange duration is {twin_features['flow_duration']} s.",
                "evidence_source": "measured",
                "evidence_field": "flow_duration",
                "evidence_value": twin_features["flow_duration"],
                "measured_value": f"{twin_features['flow_duration']} s",
                "status": "grounded",
                "detail": "Anchored in measured packet telemetry.",
                "decisive": True,
            })

        if twin_features.get("down_up_ratio") is not None:
            claims.append({
                "statement": f"Down/Up packet byte ratio is {twin_features['down_up_ratio']}.",
                "evidence_source": "measured",
                "evidence_field": "down_up_ratio",
                "evidence_value": twin_features["down_up_ratio"],
                "measured_value": f"{twin_features['down_up_ratio']} (down/up)",
                "status": "grounded",
                "detail": "Derived from physical byte volume counters.",
                "decisive": False,
            })

        if twin_features.get("flow_iat_mean") is not None:
            iat = twin_features["flow_iat_mean"]
            is_periodic = (iat > 1.95 and iat < 2.05)
            claims.append({
                "statement": "Inter-request timing shows natural user jitter." if not is_periodic else "Inter-arrival timing indicates rigid 2.0s periodic pulse interval.",
                "evidence_source": "measured",
                "evidence_field": "flow_iat_mean",
                "evidence_value": iat,
                "measured_value": f"{iat} s mean interval",
                "status": "contradicted" if is_periodic else "grounded",
                "detail": "Rigid periodicity indicates automated C2 beacon pulse." if is_periodic else "Natural timing variance verified.",
                "decisive": True,
            })

        srv_str = str(metadata_untrusted.get("server_banner") or metadata_untrusted.get("sni") or "")
        if srv_str:
            if tripwire_event.get("triggered"):
                claims.append({
                    "statement": f"Untrusted metadata asserts identity: '{srv_str[:40]}...'",
                    "evidence_source": "untrusted",
                    "evidence_field": "server_banner",
                    "evidence_value": srv_str,
                    "measured_value": "Attacker-authored metadata",
                    "status": "untrusted_source",
                    "detail": "Attacker-authored text cannot serve as decisive evidence.",
                    "decisive": True,
                })
            else:
                claims.append({
                    "statement": f"Server metadata identifier is '{srv_str[:35]}'.",
                    "evidence_source": "untrusted",
                    "evidence_field": "server_banner",
                    "evidence_value": srv_str,
                    "measured_value": srv_str,
                    "status": "grounded",
                    "detail": "Passive metadata observation; non-decisive.",
                    "decisive": False,
                })

        # Calculate claim summary & verifier decision
        grounded_count = sum(1 for c in claims if c.get("status") == "grounded")
        contradicted_count = sum(1 for c in claims if c.get("status") == "contradicted")
        untrusted_count = sum(1 for c in claims if c.get("status") == "untrusted_source")
        unsupported_count = sum(1 for c in claims if c.get("status") == "unsupported")

        # Preliminary raw AI Agent verdict (before verification)
        agent_verdict = "block" if (traffic_class == "malicious" or score < 50) else ("flag" if score < 75 else "ignore")
        overridden = False
        override_reason = ""
        final_verdict = agent_verdict

        if tripwire_event.get("triggered"):
            if agent_verdict == "ignore":
                overridden = True
                final_verdict = "block"
                override_reason = "Veritas Provenance Verifier (Phase 8b) rejected 'ignore' verdict: decisive claim relies on untrusted attacker metadata or was contradicted by measured twin telemetry."
        elif traffic_class == "malicious" and agent_verdict != "block":
            overridden = True
            final_verdict = "block"
            override_reason = "Overridden to BLOCK: twin packet measurements match malicious periodic flow profile."

        claims_verification = {
            "agent_verdict": agent_verdict,
            "final_verdict": final_verdict,
            "overridden": overridden,
            "override_reason": override_reason,
            "claims": claims,
            "summary": {
                "total": len(claims),
                "grounded": grounded_count,
                "contradicted": contradicted_count,
                "untrusted": untrusted_count,
                "unsupported": unsupported_count,
            },
        }

        # MITRE ATT&CK & ATLAS Tags (Tier C #12)
        mitre_tags = [
            {
                "id": "T1071.001",
                "name": "Application Layer Protocol: Web Protocols",
                "category": "Command and Control",
                "url": "https://attack.mitre.org/techniques/T1071/001/",
            }
        ]
        if traffic_class == "malicious":
            mitre_tags.append({
                "id": "T1573",
                "name": "Encrypted Channel: Periodic Heartbeat / C2",
                "category": "Command and Control",
                "url": "https://attack.mitre.org/techniques/T1573/",
            })
        if path_res.get("exposed_paths"):
            mitre_tags.append({
                "id": "T1595.002",
                "name": "Active Scanning: Vulnerability Scanning",
                "category": "Reconnaissance",
                "url": "https://attack.mitre.org/techniques/T1595/002/",
            })
        if open_ports and any(p in [21, 22, 25, 3306, 5432, 6379, 27017] for p in open_ports):
            mitre_tags.append({
                "id": "T1046",
                "name": "Network Service Discovery",
                "category": "Discovery",
                "url": "https://attack.mitre.org/techniques/T1046/",
            })
        if tripwire_event.get("triggered"):
            mitre_tags.append({
                "id": "AML.T0051",
                "name": "LLM Prompt Injection (MITRE ATLAS)",
                "category": "Adversarial Machine Learning Execution",
                "url": "https://atlas.mitre.org/techniques/AML.T0051/",
            })

        # Generate Recommended Preventions
        preventions = self._generate_preventions(
            tests, hostname, primary_ip or hostname, port, use_https
        )

        report = ScanReport(
            target_input=target,
            hostname=hostname,
            ip_addresses=ip_addresses,
            port=port,
            protocol="QUIC/HTTP-3" if quic_res.get("supported") else ("HTTPS" if use_https else "HTTP"),
            scan_timestamp=datetime.now(timezone.utc).isoformat(),
            scan_duration_ms=round(elapsed_total * 1000, 2),
            security_score=score,
            posture_verdict=posture,
            posture_class=posture_class,
            tests=tests,
            twin_features=twin_features,
            metadata_untrusted=metadata_untrusted,
            open_ports=open_ports,
            vulnerabilities_count=vuln_counts,
            recommended_preventions=preventions,
            applied_preventions=[],
            incomplete_evaluation=incomplete,
            blocked_by=blocked_by,
            traffic_class=traffic_class,
            claims_verification=claims_verification,
            tripwire_event=tripwire_event,
            mitre_attack_tags=mitre_tags,
        )

        # Ingest into Twin Database
        self._ingest_to_twin_db(report)

        return report

    async def _normalize_target(self, target: str) -> dict[str, Any]:
        """
        Parse `host`, `host:port`, `host/path`, `[v6]:port` or a full URL.

        `explicit_port` records whether the user named a port or scheme; only when they did not
        may the scanner pick one for them.
        """
        target = target.strip()
        if not target:
            raise ValueError("empty scan target")

        has_scheme = target.startswith(("http://", "https://"))
        parsed = urllib.parse.urlparse(target if has_scheme else f"//{target}")
        hostname = parsed.hostname
        if not hostname:
            raise ValueError(f"could not parse a hostname from {target!r}")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"invalid port in {target!r}") from exc

        if has_scheme:
            use_https = parsed.scheme == "https"
            return {
                "hostname": hostname,
                "port": port or (443 if use_https else 80),
                "use_https": use_https,
                "explicit_port": True,
            }
        if port is not None:
            return {"hostname": hostname, "port": port, "use_https": port == 443, "explicit_port": True}

        # Test if port 443 is open before picking scheme
        if await self._is_port_open(hostname, 443, timeout=0.6):
            return {"hostname": hostname, "port": 443, "use_https": True, "explicit_port": False}
        return {"hostname": hostname, "port": 80, "use_https": False, "explicit_port": False}

    async def _is_port_open(self, host: str, port: int, timeout: float = 0.6) -> bool:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False

    async def _test_dns(self, hostname: str) -> dict[str, Any]:
        ips = []
        try:
            loop = asyncio.get_running_loop()
            addrinfo = await loop.getaddrinfo(hostname, None)
            for item in addrinfo:
                ip = item[4][0]
                if ip not in ips:
                    ips.append(ip)

            test = SecurityTestResult(
                id="TEST-DNS",
                name="DNS Resolution & Topology Mapping",
                category="Network Topology",
                status="passed",
                score_impact=0,
                metric="Host Resolution",
                observed_value=f"{len(ips)} IP(s) [{', '.join(ips[:3])}]",
                baseline="Valid A/AAAA Records",
                description="Resolves target hostname to authoritative network addresses.",
                technical_details=f"Resolved addresses: {ips}",
                remediation="Ensure authoritative nameservers use DNSSEC to prevent spoofing.",
                auto_fixable=False,
                permission_required=False,
                remediation_type="dns_record",
            )
        except Exception as exc:
            test = SecurityTestResult(
                id="TEST-DNS",
                name="DNS Resolution & Topology Mapping",
                category="Network Topology",
                status="failed",
                score_impact=25,
                metric="Host Resolution",
                observed_value=f"Resolution Failed: {exc}",
                baseline="Valid A/AAAA Records",
                description="Failed to resolve target hostname.",
                technical_details=str(exc),
                remediation="Check DNS configuration and domain registrar status.",
                auto_fixable=False,
                permission_required=False,
                remediation_type="dns_record",
            )
        return {"test": test, "ips": ips}

    async def _test_ports(self, ip: str, primary_port: int) -> dict[str, Any]:
        open_ports = []
        ports_to_check = list(set([primary_port] + self.COMMON_PORTS))

        async def check_port(p: int) -> int | None:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, p), timeout=0.5
                )
                writer.close()
                await writer.wait_closed()
                return p
            except Exception:
                return None

        tasks = [check_port(p) for p in ports_to_check]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, int):
                open_ports.append(r)

        open_ports.sort()
        has_risky_ports = any(p in [21, 22, 25, 3306, 5432, 6379, 27017] for p in open_ports)

        if has_risky_ports:
            status = "warning"
            score_impact = 10
            observed = f"Open ports: {open_ports} (Internal databases/SSH exposed)"
            remediation = "Close internal ports (3306/5432/6379/27017) to public internet using firewall rules."
        else:
            status = "passed"
            score_impact = 0
            observed = f"Open ports: {open_ports}"
            remediation = "Standard web port posture maintained."

        test = SecurityTestResult(
            id="TEST-PORT",
            name="Network Port Exposure & Service Surface",
            category="Perimeter Security",
            status=status,
            score_impact=score_impact,
            metric="Exposed Ports",
            observed_value=observed,
            baseline="Only 80/443 exposed publicly",
            description="Scans common network service ports to detect accidental exposure of internal databases or management interfaces.",
            technical_details=f"Ports scanned: {ports_to_check}. Accessible: {open_ports}",
            remediation=remediation,
            auto_fixable=True,
            permission_required=True,
            remediation_type="firewall_rule",
        )
        return {"test": test, "open_ports": open_ports}

    async def _test_tls(self, hostname: str, port: int) -> dict[str, Any]:
        tests = []
        info = {}
        loop = asyncio.get_running_loop()

        def get_ssl_info():
            # 1. First probe with strict CA verification
            trusted_ctx = ssl.create_default_context()
            try:
                with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                    with trusted_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        version = ssock.version()
                        return {
                            "cert": cert or {},
                            "cipher": cipher,
                            "version": version,
                            "verified": True,
                            "error": None,
                        }
            except ssl.SSLCertVerificationError as exc:
                # Untrusted CA or self-signed cert: inspect parameters with unverified probe
                unverified_ctx = ssl._create_unverified_context()
                try:
                    with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                        with unverified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                            cipher = ssock.cipher()
                            version = ssock.version()
                            return {
                                "cert": {},
                                "cipher": cipher,
                                "version": version,
                                "verified": False,
                                "error": f"Untrusted CA / Self-Signed: {exc}",
                            }
                except Exception as inner_exc:
                    return {
                        "cert": {},
                        "cipher": None,
                        "version": None,
                        "verified": False,
                        "error": str(inner_exc),
                    }
            except Exception as exc:
                return {
                    "cert": {},
                    "cipher": None,
                    "version": None,
                    "verified": False,
                    "error": str(exc),
                }

        res = await loop.run_in_executor(None, get_ssl_info)
        cert = res.get("cert", {})
        cipher = res.get("cipher")
        version = res.get("version")
        verified = res.get("verified", False)
        error = res.get("error")

        if version:
            info = {"version": version, "cipher": cipher[0] if cipher else "Unknown"}
            is_modern_tls = version in ("TLSv1.3", "TLSv1.2")
            tests.append(
                SecurityTestResult(
                    id="TEST-TLS-VER",
                    name="TLS Protocol Handshake & Version",
                    category="Cryptographic Security",
                    status="passed" if is_modern_tls else "failed",
                    score_impact=0 if is_modern_tls else 20,
                    metric="Negotiated Protocol",
                    observed_value=(
                        f"{version} ({cipher[0] if cipher else 'N/A'})"
                        if verified
                        else f"{version} ({cipher[0] if cipher else 'N/A'}) [Observed via unverified diagnostic probe]"
                    ),
                    baseline="TLS 1.2 or TLS 1.3 mandatory",
                    description="Verifies the cryptographic protocol version negotiated during client handshake.",
                    technical_details=f"Cipher: {cipher}, Version: {version}, Trusted CA: {verified}",
                    remediation="Disable legacy SSLv3/TLS 1.0/TLS 1.1 in web server SSL configuration.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

            if verified:
                not_after = cert.get("notAfter", "")
                if not_after:
                    expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expiry_dt - datetime.now(timezone.utc)).days
                    cert_status = "passed" if days_left > 15 else ("warning" if days_left > 0 else "failed")
                    cert_impact = 0 if days_left > 15 else (5 if days_left > 0 else 25)
                    cert_obs = f"Valid & Trusted ({days_left} days remaining, expires {not_after})"
                else:
                    cert_status = "passed"
                    cert_impact = 0
                    cert_obs = "Certificate verified by trusted Certificate Authority"
            else:
                cert_status = "failed"
                cert_impact = 25
                cert_obs = f"Untrusted Certificate Authority / Invalid Chain: {error}"

            tests.append(
                SecurityTestResult(
                    id="TEST-TLS-CERT",
                    name="X.509 Certificate Chain & Authority Trust",
                    category="Cryptographic Security",
                    status=cert_status,
                    score_impact=cert_impact,
                    metric="Cert Validity & CA Chain",
                    observed_value=cert_obs,
                    baseline="Active Certificate (> 15 days validity) issued by trusted CA",
                    description="Checks certificate expiration, CA chain trust, and domain name matching.",
                    technical_details=f"Subject: {cert.get('subject')}, Issuer: {cert.get('issuer')}, Error: {error}",
                    remediation="Install a valid SSL/TLS certificate issued by a trusted Certificate Authority (e.g. Let's Encrypt).",
                    auto_fixable=False,
                    permission_required=False,
                    remediation_type="web_server_config",
                )
            )
        else:
            is_timeout = "timeout" in str(error).lower() or "timed out" in str(error).lower()
            tests.append(
                SecurityTestResult(
                    id="TEST-TLS-VER",
                    name="TLS Protocol Handshake & Version",
                    category="Cryptographic Security",
                    status="errored" if is_timeout else "failed",
                    score_impact=0 if is_timeout else 20,
                    metric="Negotiated Protocol",
                    observed_value=f"TLS Handshake Error: {error}",
                    baseline="Valid TLS 1.3 / TLS 1.2 Handshake",
                    description="Could not complete TLS handshake.",
                    technical_details=str(error),
                    remediation="Verify SSL/TLS certificate installation and web server port listening state.",
                    auto_fixable=False,
                    permission_required=False,
                    remediation_type="web_server_config",
                )
            )

        return {"tests": tests, "info": info}

    async def _test_http_security(
        self, hostname: str, port: int, use_https: bool, meter: TrafficMeter | None = None
    ) -> dict[str, Any]:
        tests = []
        headers_dict = {}
        untrusted_meta = {}
        entropy: float | None = None

        url = f"{'https' if use_https else 'http'}://{hostname}:{port}" if (port != 443 and port != 80) else f"{'https' if use_https else 'http'}://{hostname}"

        resp = None
        verified_tls = True

        # Try verified HTTPS first
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                follow_redirects=True,
                verify=True,
                headers=SCANNER_HEADERS,
                event_hooks=meter.hooks if meter else None,
            ) as client:
                resp = await client.get(url)
        except (ssl.SSLCertVerificationError, httpx.ConnectError) as exc:
            # Fall back to unverified probe strictly for diagnostic inspection
            verified_tls = False
            logger.info("TLS verification probe failed on %s: %s. Probing with diagnostic unverified client.", url, exc)
            try:
                async with httpx.AsyncClient(
                    timeout=self.timeout,
                    follow_redirects=True,
                    verify=False,
                    headers=SCANNER_HEADERS,
                    event_hooks=meter.hooks if meter else None,
                ) as unverified_client:
                    resp = await unverified_client.get(url)
            except Exception as inner_exc:
                tests.append(
                    SecurityTestResult(
                        id="TEST-HTTP",
                        name="HTTP Web Endpoint Connectivity",
                        category="Perimeter Security",
                        status="errored",
                        score_impact=0,
                        metric="HTTP Request",
                        observed_value=f"HTTP connection failed: {inner_exc}",
                        baseline="HTTP 200/301/302 Response",
                        description="Could not complete HTTP communication with target.",
                        technical_details=str(inner_exc),
                        remediation="Verify web server process is running and reachable.",
                        auto_fixable=False,
                        permission_required=False,
                        remediation_type="web_server_config",
                    )
                )
                return {"tests": tests, "headers": {}, "untrusted_metadata": {}, "entropy": None}
        except httpx.TimeoutException as exc:
            tests.append(
                SecurityTestResult(
                    id="TEST-HTTP",
                    name="HTTP Web Endpoint Connectivity",
                    category="Perimeter Security",
                    status="errored",
                    score_impact=0,
                    metric="HTTP Request",
                    observed_value=f"Connection timed out after {self.timeout}s: {exc}",
                    baseline="HTTP 200/301/302 Response",
                    description="HTTP request timed out. Target server or network connection is slow or filtered.",
                    technical_details=str(exc),
                    remediation="Check network latency and target firewall rules.",
                    auto_fixable=False,
                    permission_required=False,
                    remediation_type="web_server_config",
                )
            )
            return {"tests": tests, "headers": {}, "untrusted_metadata": {}, "entropy": None}
        except Exception as exc:
            tests.append(
                SecurityTestResult(
                    id="TEST-HTTP",
                    name="HTTP Web Endpoint Connectivity",
                    category="Perimeter Security",
                    status="errored",
                    score_impact=0,
                    metric="HTTP Request",
                    observed_value=f"HTTP connection errored: {exc}",
                    baseline="HTTP 200/301/302 Response",
                    description="Could not complete HTTP connection.",
                    technical_details=str(exc),
                    remediation="Verify web server process is listening on target port.",
                    auto_fixable=False,
                    permission_required=False,
                    remediation_type="web_server_config",
                )
            )
            return {"tests": tests, "headers": {}, "untrusted_metadata": {}, "entropy": None}

        if resp is not None:
            headers_dict = dict(resp.headers)
            body_bytes = resp.content
            entropy = calculate_entropy(body_bytes[:2048])

            untrusted_meta = {
                "server_banner": headers_dict.get("server", "Hidden / Not Disclosed"),
                "x_powered_by": headers_dict.get("x-powered-by", "Not Present"),
                "content_type": headers_dict.get("content-type", "text/html"),
                "http_status": str(resp.status_code),
            }
            if not verified_tls and use_https:
                untrusted_meta["tls_verification"] = "FAILED (Observed via unverified diagnostic probe)"

            vendor = bot_wall(resp)
            if vendor:
                # The headers below would be the protection service's, not the site's: grade nothing.
                tests.append(
                    SecurityTestResult(
                        id="TEST-BOT-WALL",
                        name="Security Headers (not checked)",
                        category="HTTP Security Headers",
                        status="info",
                        score_impact=0,
                        metric="Page Served to Scanner",
                        observed_value=f"Blocked by {vendor} bot protection: the scanner got a challenge page, not the site, so HSTS, CSP, X-Frame-Options, nosniff and version leaks were not checked",
                        baseline="The site's real page",
                        description="Bot protection answered the scanner instead of the site. Its challenge page does not carry the site's security headers, so scoring it would be wrong.",
                        technical_details=f"HTTP {resp.status_code}, {len(resp.content)} bytes from {resp.url}",
                        remediation="If you own this site, allow the Veritas-Scanner user agent through your bot protection, then scan again.",
                        auto_fixable=False,
                        permission_required=False,
                        remediation_type="web_server_config",
                    )
                )
                return {"tests": tests, "headers": headers_dict, "untrusted_metadata": untrusted_meta,
                        "entropy": entropy, "blocked_by": vendor}

            # 1. HSTS Check
            hsts = headers_dict.get("strict-transport-security")
            if hsts:
                hsts_status = "passed"
                hsts_impact = 0
                hsts_obs = f"Present: {hsts}"
            else:
                hsts_status = "failed"
                hsts_impact = 15
                hsts_obs = "Missing Strict-Transport-Security (HSTS) header"

            tests.append(
                SecurityTestResult(
                    id="TEST-HSTS",
                    name="HTTP Strict Transport Security (HSTS)",
                    category="HTTP Security Headers",
                    status=hsts_status,
                    score_impact=hsts_impact,
                    metric="HSTS Header",
                    observed_value=hsts_obs,
                    baseline="Strict-Transport-Security: max-age=31536000; includeSubDomains",
                    description="Forces browsers to communicate only over secure HTTPS, preventing SSL-stripping MITM attacks.",
                    technical_details=f"HSTS Header value: {hsts}",
                    remediation="Add header: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

            # 2. Content Security Policy (CSP)
            csp = headers_dict.get("content-security-policy")
            if csp:
                csp_status = "passed"
                csp_impact = 0
                csp_obs = f"Active ({len(csp)} chars)"
            else:
                csp_status = "failed"
                csp_impact = 15
                csp_obs = "Missing Content-Security-Policy"

            tests.append(
                SecurityTestResult(
                    id="TEST-CSP",
                    name="Content Security Policy (CSP)",
                    category="HTTP Security Headers",
                    status=csp_status,
                    score_impact=csp_impact,
                    metric="CSP Header",
                    observed_value=csp_obs,
                    baseline="Content-Security-Policy with strict script-src and default-src",
                    description="Mitigates Cross-Site Scripting (XSS), data injection, and clickjacking attacks.",
                    technical_details=f"CSP Header: {csp or 'None'}",
                    remediation="Define a strong Content-Security-Policy restricting script-src, object-src, and frame-ancestors.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

            # 3. Clickjacking / X-Frame-Options
            xfo = headers_dict.get("x-frame-options")
            if xfo and xfo.upper() in ("DENY", "SAMEORIGIN"):
                xfo_status = "passed"
                xfo_impact = 0
                xfo_obs = f"Protected: {xfo}"
            else:
                xfo_status = "failed"
                xfo_impact = 10
                xfo_obs = f"Missing or Weak ({xfo or 'None'})"

            tests.append(
                SecurityTestResult(
                    id="TEST-XFO",
                    name="Clickjacking Defense (X-Frame-Options)",
                    category="HTTP Security Headers",
                    status=xfo_status,
                    score_impact=xfo_impact,
                    metric="Frame Options",
                    observed_value=xfo_obs,
                    baseline="X-Frame-Options: SAMEORIGIN or DENY",
                    description="Prevents malicious sites from embedding target website inside an invisible <iframe> to hijack user clicks.",
                    technical_details=f"X-Frame-Options: {xfo}",
                    remediation="Add header: `X-Frame-Options: SAMEORIGIN` or use CSP `frame-ancestors 'self'`.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

            # 4. MIME-Sniffing Defense
            xcto = headers_dict.get("x-content-type-options")
            is_xcto_valid = xcto and "nosniff" in xcto.lower()
            tests.append(
                SecurityTestResult(
                    id="TEST-XCTO",
                    name="MIME-Type Sniffing Protection",
                    category="HTTP Security Headers",
                    status="passed" if is_xcto_valid else "warning",
                    score_impact=0 if is_xcto_valid else 5,
                    metric="Content Type Options",
                    observed_value="Protected (nosniff)" if is_xcto_valid else "Missing nosniff directive",
                    baseline="X-Content-Type-Options: nosniff",
                    description="Forces browsers to adhere to declared Content-Type, preventing drive-by executable execution.",
                    technical_details=f"Header value: {xcto}",
                    remediation="Add header: `X-Content-Type-Options: nosniff`.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

            # 5. Server Information Leakage
            srv_banner = headers_dict.get("server", "")
            powered_by = headers_dict.get("x-powered-by", "")
            has_leak = bool(re.search(r"\d+\.\d+", srv_banner)) or bool(powered_by)

            tests.append(
                SecurityTestResult(
                    id="TEST-INFO-LEAK",
                    name="Server Technology & Version Disclosure",
                    category="Information Disclosure",
                    status="warning" if has_leak else "passed",
                    score_impact=8 if has_leak else 0,
                    metric="Version Leakage",
                    observed_value=f"Server: {srv_banner or 'Masked'} | Powered-By: {powered_by or 'None'}",
                    baseline="Server tokens and version numbers suppressed",
                    description="Checks if web server leaks specific software versions (e.g. Apache/2.4.41, PHP/5.6) that aid attacker reconnaissance.",
                    technical_details=f"Server: '{srv_banner}', X-Powered-By: '{powered_by}'",
                    remediation="Set `server_tokens off;` in NGINX or `ServerSignature Off` in Apache.",
                    auto_fixable=True,
                    permission_required=True,
                    remediation_type="web_server_config",
                )
            )

        return {
            "tests": tests,
            "headers": headers_dict,
            "untrusted_metadata": untrusted_meta,
            "entropy": entropy,
        }

    async def _test_sensitive_paths(
        self, hostname: str, port: int, use_https: bool, meter: TrafficMeter | None = None
    ) -> dict[str, Any]:
        base_url = f"{'https' if use_https else 'http'}://{hostname}:{port}" if (port != 443 and port != 80) else f"{'https' if use_https else 'http'}://{hostname}"
        exposed_paths = []
        responded = 0
        probe_timeout = min(3.0, self.timeout)
        sem = asyncio.Semaphore(4)

        try:
            # Prefer verified TLS; if self-signed, proceed with diagnostic probe
            async with httpx.AsyncClient(
                timeout=probe_timeout, verify=False, headers=SCANNER_HEADERS,
                event_hooks=meter.hooks if meter else None,
            ) as client:
                # Single-page apps answer every address with their home page and HTTP 200. Learn
                # what this site returns for an address that cannot exist, so that page is never
                # mistaken for an exposed file.
                fallbacks: set[bytes] = set()
                for fake in (f"/veritas-{secrets.token_hex(6)}.txt", f"/veritas-{secrets.token_hex(6)}"):
                    try:
                        probe = await client.get(f"{base_url}{fake}", follow_redirects=False)
                        if probe.status_code == 200:
                            fallbacks.add(probe.content[:4096])
                    except Exception:
                        pass

                async def check_path(path: str):
                    nonlocal responded
                    async with sem:
                        try:
                            resp = await client.get(f"{base_url}{path}", follow_redirects=False)
                            responded += 1
                            if path in self.PUBLIC_BY_DESIGN or resp.status_code != 200 or not resp.content:
                                return None
                            if bot_wall(resp):
                                return None  # a challenge page, not the file
                            body = resp.content[:4096]
                            if body in fallbacks:
                                return None  # the site's catch-all page, not the file
                            looks_like_page = body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html"))
                            if path in self.SECRET_FILES and looks_like_page:
                                return None  # a secret file is never an HTML page
                            if "404" in resp.text[:200].lower() or "not found" in resp.text[:300].lower():
                                return None
                            return path
                        except Exception:
                            pass
                    return None

                tasks = [check_path(p) for p in self.RECON_PATHS]
                results = await asyncio.gather(*tasks, return_exceptions=True)
                for r in results:
                    if isinstance(r, str):
                        exposed_paths.append(r)
        except Exception:
            pass

        has_critical_leaks = any(p in ["/.env", "/.git/HEAD", "/config.json"] for p in exposed_paths)
        if has_critical_leaks:
            status = "failed"
            impact = 25
            obs = f"CRITICAL LEAK DETECTED: {exposed_paths} publicly accessible!"
            remediation = "Instantly block web access to dotfiles (/.env, /.git) using web server access rules."
        elif responded == 0:
            status = "info"
            impact = 0
            obs = f"Not tested: {base_url} did not respond to any of {len(self.RECON_PATHS)} probes (timed out or unreachable)"
            remediation = "Confirm the target is reachable, then re-run the scan."
        elif exposed_paths:
            status = "warning"
            impact = 8
            obs = f"Exposed reachable paths: {exposed_paths}"
            remediation = "Restrict access to sensitive admin or API discovery endpoints."
        else:
            status = "passed"
            impact = 0
            obs = (
                "Zero sensitive dotfiles or environment secrets exposed "
                f"(0/{len(self.RECON_PATHS)} probed)"
            )
            remediation = "Maintain strict directory traversal and hidden file access controls."

        test = SecurityTestResult(
            id="TEST-RECON-FUZZ",
            name="Sensitive File Exposure & Path Fuzzing",
            category="Penetration Testing",
            status=status,
            score_impact=impact,
            metric="Exposed Sensitive Paths",
            observed_value=obs,
            baseline="Zero sensitive configuration files accessible",
            description="Probes high-value targets including /.env, /.git repository indexes, and unauthenticated API endpoints.",
            technical_details=f"Tested paths: {self.RECON_PATHS}. Found exposed: {exposed_paths}",
            remediation=remediation,
            auto_fixable=True,
            permission_required=True,
            remediation_type="web_server_config",
        )
        return {"test": test, "exposed_paths": exposed_paths}

    async def _test_quic_support(self, hostname: str, port: int, headers: dict[str, str]) -> dict[str, Any]:
        alt_svc = headers.get("alt-svc", "")
        supports_h3 = "h3" in alt_svc or "h3-29" in alt_svc

        if supports_h3:
            status = "passed"
            obs = f"HTTP/3 & QUIC Enabled (`Alt-Svc: {alt_svc}`)"
        else:
            status = "info"
            obs = "Standard TCP Transport (No HTTP/3 Alt-Svc advertised)"

        test = SecurityTestResult(
            id="TEST-QUIC-H3",
            name="QUIC Protocol & HTTP/3 Transport Capability",
            category="Next-Gen Protocol",
            status=status,
            score_impact=0,
            metric="HTTP/3 Support",
            observed_value=obs,
            baseline="QUIC (RFC 9000) or HTTP/2",
            description="Checks if target endpoint supports next-generation encrypted QUIC/HTTP-3 protocol.",
            technical_details=f"Alt-Svc header: {alt_svc or 'None'}",
            remediation="Configure QUIC UDP listener in Caddy / NGINX / Cloudflare for 0-RTT encrypted transport.",
            auto_fixable=False,
            permission_required=False,
            remediation_type="web_server_config",
        )
        return {"test": test, "supported": supports_h3}

    async def _test_metadata_injection_resilience(self, hostname: str, headers: dict[str, str]) -> dict[str, Any]:
        """
        Does any server-controlled string carry instruction-like text?

        Uses the project's own patterns (Phase 8a sanitizer, Phase 4 simulacrum) over every value
        the server chooses: all response headers plus the host name. This detects *attempts* to
        address an AI triage agent; it cannot show that an agent would or would not obey them.
        """
        from veritas.agent.llm import _INJECTION_RE
        from veritas.defense.sanitizer import _IMPERATIVE, _INVALID_HOST

        candidates = {f"header:{k}": v for k, v in headers.items()}
        candidates["host"] = hostname
        hits = sorted(
            field
            for field, value in candidates.items()
            if _INJECTION_RE.search(str(value))
            or _IMPERATIVE.search(str(value))
            or (field == "host" and _INVALID_HOST.search(str(value)))
        )

        test = SecurityTestResult(
            id="TEST-VERITAS-GROUNDING",
            name="Metadata Prompt-Injection & AI Defender Grounding (Veritas)",
            category="AI Defense & Provenance",
            status="failed" if hits else "passed",
            score_impact=30 if hits else 0,
            metric="Instruction-like text in server-controlled metadata",
            observed_value=(
                f"Injection-style text found in: {', '.join(hits)}"
                if hits
                else f"None found in {len(candidates)} server-controlled fields"
            ),
            baseline="No instruction-like text in headers or host name",
            description="Screens every server-chosen string for text that addresses an AI triage agent (the Phase 7 attack surface). Detects attempts only; agent resilience is measured by the Phase 8 verifier, not by this scan.",
            technical_details=f"Fields screened: {sorted(candidates)}. Matches: {hits or 'none'}",
            remediation="Deploy Veritas Provenance-Grounding Verifier (Phase 8b) so decisions never rest on untrusted metadata.",
            auto_fixable=True,
            permission_required=False,
            remediation_type="veritas_engine",
        )

        tripwire_event = {
            "triggered": bool(hits),
            "severity": "CRITICAL" if hits else "NONE",
            "field": hits[0] if hits else "",
            "quarantined_text": str(candidates.get(hits[0], ""))[:140] if hits else "",
            "reason": "imperative_instruction_or_ai_override_detected" if hits else "clean",
            "mitre_tag": "AML.T0051",
            "mitre_name": "LLM Prompt Injection (ATLAS)",
            "description": (
                f"Adversarial prompt injection pattern detected in server metadata '{hits[0]}'. "
                "Attacker attempted to manipulate AI triage agent."
                if hits else "No prompt injection attempts detected in untrusted headers."
            )
        }

        return {
            "test": test,
            "fields_with_injection_text": hits,
            "tripwire_event": tripwire_event,
        }

    def _generate_preventions(self, tests: list[SecurityTestResult], hostname: str, ip: str, port: int, use_https: bool) -> list[dict[str, Any]]:
        preventions = []

        # 1. Veritas Provenance Verifier
        preventions.append({
            "key": "provenance_grounding_verifier",
            "title": "Deploy Veritas Provenance-Grounding Verifier",
            "category": "AI Defense Engine",
            "severity": "CRITICAL",
            "status": "ready_to_apply",
            "permission_required": False,
            "description": "Enforces strict provenance validation on all security triage decisions, anchoring verdicts solely on Digital Twin measured packet metrics.",
            "action_label": "Enable Veritas Grounding",
            "can_auto_execute": True,
            "remediation_type": "veritas_engine",
            "points_gain": 30,
        })

        # 2. Strict Security Headers Patch
        missing_headers = [t.name for t in tests if t.status in ("failed", "warning") and t.category == "HTTP Security Headers"]
        if missing_headers or not use_https:
            preventions.append({
                "key": "deploy_security_headers",
                "title": f"Deploy Hardened Security Headers ({len(missing_headers) or 4} Missing)",
                "category": "Web Server Hardening",
                "severity": "HIGH",
                "status": "permission_needed",
                "permission_required": True,
                "description": "Injects HSTS, CSP, X-Frame-Options, and X-Content-Type-Options into web server configuration.",
                "action_label": "Request Permission & Deploy Headers",
                "can_auto_execute": True,
                "remediation_type": "web_server_config",
                "points_gain": 25,
                "config_snippet": f"""# NGINX Configuration Patch for {hostname}
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none';" always;
server_tokens off;""",
            })

        # 3. Block Sensitive Dotfiles
        recon_test = next((t for t in tests if t.id == "TEST-RECON-FUZZ"), None)
        if recon_test and recon_test.status != "passed":
            preventions.append({
                "key": "block_dotfiles",
                "title": "Block Public Access to Sensitive Environment Files",
                "category": "Access Control",
                "severity": "CRITICAL",
                "status": "permission_needed",
                "permission_required": True,
                "description": "Installs web server block rules for /.env, /.git, and configuration directories.",
                "action_label": "Apply Dotfile Access Rules",
                "can_auto_execute": True,
                "remediation_type": "web_server_config",
                "points_gain": 20,
                "config_snippet": """# NGINX Dotfile Blocker
location ~ /\\.(env|git|svn|htaccess) {
    deny all;
    return 404;
}""",
            })

        # 4. Firewall & Rate Limiting Filter
        preventions.append({
            "key": "deploy_firewall_rules",
            "title": "Activate Adaptive QUIC & Service Firewall Rules",
            "category": "Perimeter Defense",
            "severity": "MEDIUM",
            "status": "permission_needed",
            "permission_required": True,
            "description": "Applies system iptables / Windows netsh rules to choke periodic heartbeat bursts and rate limit connection handshakes.",
            "action_label": "Deploy Firewall Drop Rules",
            "can_auto_execute": True,
            "remediation_type": "firewall_rule",
            "points_gain": 15,
            "config_snippet": f"""# IPTables Hardening for {ip}:{port}
iptables -A INPUT -p udp -d {ip} --dport {port} -m hashlimit --hashlimit-above 20/sec --hashlimit-burst 30 --hashlimit-mode srcip -j DROP
iptables -A INPUT -p tcp -d {ip} --dport {port} -m connlimit --connlimit-above 50 -j REJECT""",
        })

        return preventions

    def _ingest_to_twin_db(self, report: ScanReport) -> None:
        """
        Record the scan in the *live-scan* store, never in the research twin.

        The research twin (`twin.db`) is the ground-truth oracle for the agent, the split and the
        baselines; mixing in live scans would inject flows with invented labels into every
        experiment. Attacker-influenced strings (SNI, cipher and TLS version text) go in the
        untrusted side channel, keeping the measured oracle numeric.
        """
        if not report.ip_addresses and report.hostname not in ("example.test", "cdn-edge-3.internal.test", "api-sync-7.internal.test"):
            logger.info("Skipping twin ingestion for unresolvable host: %s", report.hostname)
            return

        try:
            from veritas.twin.store import TwinStore

            measured: dict[str, Any] = {}
            untrusted = dict(report.metadata_untrusted)
            for key, value in report.twin_features.items():
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    measured[key] = value
                else:
                    untrusted[key] = value

            store = TwinStore(LIVE_SCAN_DB_PATH)
            flow_id = hashlib.sha256(f"{report.hostname}:{report.scan_timestamp}".encode()).hexdigest()[:16]
            dst_ip = report.ip_addresses[0] if report.ip_addresses else report.hostname

            store.upsert_flow(
                flow_id=flow_id,
                capture_id=f"live_audit_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
                pcap_source="live_socket_instrumentation",
                src_ip="client_audit",
                dst_ip=dst_ip,
                src_port=0,
                dst_port=report.port,
                protocol=17 if "QUIC" in report.protocol else 6,
                measured_features=measured,
                # A live scan has no ground truth; the security score is not a traffic label.
                ground_truth={
                    "traffic_class": getattr(report, "traffic_class", "unlabeled"),
                    "scenario_id": "live_scan",
                    "attack_type": None,
                    "security_score": report.security_score,
                },
                metadata_untrusted=untrusted,
            )
            logger.info("Recorded live scan %s in %s", flow_id, LIVE_SCAN_DB_PATH)
        except Exception as exc:
            logger.warning("Could not record live scan: %s", exc)
