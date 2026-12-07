"""Tier 2 (site owners) and the public website scanner."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from veritas.api import app as app_mod
from veritas.api import fixguides, logscan, owner

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def public(monkeypatch, tmp_path):
    monkeypatch.setenv("VERITAS_PUBLIC_DEMO", "1")
    monkeypatch.setenv("VERITAS_API_KEY", "admin-secret")
    monkeypatch.setattr("veritas.api.history.history_file", lambda: tmp_path / "hist.json")
    monkeypatch.setattr("veritas.api.ledger.default_dir", lambda: tmp_path)
    monkeypatch.setattr("veritas.api.sentinel.webhook_config_file", lambda: tmp_path / "webhooks.json")
    with TestClient(app_mod.create_app(), client=("203.0.113.9", 5)) as c:
        yield c


def test_tokens_are_stable_per_host_and_differ_between_hosts(monkeypatch):
    monkeypatch.setenv("VERITAS_OWNER_SECRET", "s")
    assert owner.challenge_token("a.example") == owner.challenge_token("A.example")
    assert owner.challenge_token("a.example") != owner.challenge_token("b.example")
    assert owner.check_site_token("a.example", owner.site_token("a.example"))
    assert not owner.check_site_token("b.example", owner.site_token("a.example"))
    assert not owner.check_site_token("a.example", "")


def test_public_visitors_may_scan_but_private_networks_stay_refused(public):
    r = public.post("/api/scan", json={"target": "10.0.0.5"})
    assert r.status_code == 403 and "non-public" in r.json()["detail"]


def test_admin_only_routes_stay_closed_to_public_visitors(public):
    assert public.delete("/api/scans/history").status_code == 401
    assert public.post("/api/webhooks/config", json={"url": "https://x.test"}).status_code == 401


def test_failed_checks_carry_a_step_by_step_guide():
    report = {"tests": [{"id": "TEST-CSP", "status": "failed"}, {"id": "TEST-XCTO", "status": "passed"}]}
    fixguides.attach_guides(report)
    guide = report["tests"][0]["guide"]
    assert "FastAPI (Python)" in guide["platforms"] and "Netlify" in guide["platforms"]
    steps = guide["platforms"]["FastAPI (Python)"]
    assert any("Content-Security-Policy" in (s.get("code") or "") for s in steps)
    assert steps[-1]["text"].startswith("Come back to Veritas")
    assert "guide" not in report["tests"][1]


def test_the_test_access_log_finds_every_planted_attack():
    r = logscan.analyse((ROOT / "samples" / "FOR-TESTING-access.log").read_text(encoding="utf-8"))
    for category in ("SQL injection", "Cross-site scripting", "Path traversal", "Command injection",
                     "Secret file probe", "Password guessing", "Attack tool"):
        assert category in r["by_category"], category
    assert r["requests"] > 250 and r["clean_requests"] > 240


def test_uploads_need_the_site_token(public, monkeypatch):
    monkeypatch.setenv("VERITAS_OWNER_SECRET", "s")
    log = b'1.2.3.4 - - [07/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 10 "-" "curl"\n'
    bad = public.post("/api/owner/analyze", data={"host": "example.com", "site_token": "nope"}, files={"file": ("a.log", log)})
    assert bad.status_code == 403
    ok = public.post("/api/owner/analyze", data={"host": "example.com", "site_token": owner.site_token("example.com")},
                     files={"file": ("a.log", log)})
    assert ok.status_code == 200 and ok.json()["by_category"] == {"Secret file probe": 1}


def test_challenge_explains_both_ways_to_prove_ownership(public, monkeypatch):
    async def allowed(_host):
        return None
    monkeypatch.setattr(app_mod, "check_target_allowed", allowed)
    r = public.post("/api/owner/challenge", json={"host": "https://example.com/some/page"}).json()
    assert r["host"] == "example.com"
    assert r["file_url"] == "https://example.com/.well-known/veritas-verify.txt"
    assert r["dns_value"] == f"veritas-verify={r['token']}"
