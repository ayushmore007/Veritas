"""Site ownership: prove you control a site before Veritas analyses its traffic.

The same idea as Google Search Console: Veritas issues a token for a host name; the owner publishes
it as a file on the site or as a DNS TXT record; Veritas fetches it and, if it matches, issues a
site token. Uploads of traffic (captures, access logs) must carry that site token, so nobody can
use Veritas to analyse a site they do not control.

Tokens are HMACs of the host name under a server secret, so the server keeps no state: the same
host always gets the same challenge, and a site token can be checked without a database. The secret
is VERITAS_OWNER_SECRET, else VERITAS_API_KEY (stable across restarts on Render), else a random
value kept in the data directory for local runs.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from pathlib import Path

import httpx

from veritas.testbed.config import project_root

FILE_PATH = "/.well-known/veritas-verify.txt"
DNS_PREFIX = "veritas-verify="


def _secret() -> bytes:
    for name in ("VERITAS_OWNER_SECRET", "VERITAS_API_KEY"):
        value = os.environ.get(name, "").strip()
        if value:
            return value.encode()
    path: Path = project_root() / "data" / "processed" / "owner_secret"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_hex(32), encoding="utf-8")
    return path.read_text(encoding="utf-8").strip().encode()


def _mac(purpose: str, host: str, length: int) -> str:
    return hmac.new(_secret(), f"{purpose}:{host.lower()}".encode(), hashlib.sha256).hexdigest()[:length]


def challenge_token(host: str) -> str:
    return _mac("challenge", host, 32)


def site_token(host: str) -> str:
    return _mac("site", host, 40)


def check_site_token(host: str, token: str) -> bool:
    return bool(token) and hmac.compare_digest(site_token(host), token.strip())


def challenge(host: str) -> dict:
    token = challenge_token(host)
    return {
        "host": host,
        "token": token,
        "file_url": f"https://{host}{FILE_PATH}",
        "file_path": FILE_PATH,
        "file_content": token,
        "dns_name": host,
        "dns_type": "TXT",
        "dns_value": f"{DNS_PREFIX}{token}",
    }


async def _file_has_token(host: str, token: str) -> tuple[bool, str]:
    url = f"https://{host}{FILE_PATH}"
    try:
        # No redirects: a redirect could hop to a host the private-address guard never checked.
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            r = await client.get(url, headers={"User-Agent": "Veritas-Verify/1.0"})
    except httpx.HTTPError as exc:
        return False, f"Could not open {url} ({type(exc).__name__})."
    if r.status_code != 200:
        return False, f"{url} answered HTTP {r.status_code}; the file is not there yet."
    if token in r.text:
        return True, f"Found the token in {url}."
    if r.text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        return False, f"{url} returned a web page instead of the verification file, so the file is not there yet."
    return False, f"{url} exists but does not contain the token."


async def _dns_has_token(host: str, token: str) -> tuple[bool, str]:
    # DNS over HTTPS, so no DNS library is needed and the lookup works from any host.
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": host, "type": "TXT"},
                headers={"Accept": "application/dns-json"},
            )
        answers = [a.get("data", "").strip('"') for a in r.json().get("Answer", [])]
    except (httpx.HTTPError, ValueError) as exc:
        return False, f"DNS lookup failed ({type(exc).__name__})."
    if f"{DNS_PREFIX}{token}" in answers:
        return True, f"Found the TXT record on {host}."
    return False, f"No TXT record `{DNS_PREFIX}…` with this token on {host} yet (DNS changes can take a few minutes)."


async def verify(host: str) -> dict:
    token = challenge_token(host)
    ok_file, file_msg = await _file_has_token(host, token)
    if ok_file:
        return {"verified": True, "method": "file", "message": file_msg, "site_token": site_token(host), "host": host}
    ok_dns, dns_msg = await _dns_has_token(host, token)
    if ok_dns:
        return {"verified": True, "method": "dns", "message": dns_msg, "site_token": site_token(host), "host": host}
    return {"verified": False, "host": host, "message": f"{file_msg} {dns_msg}"}
