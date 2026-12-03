"""Sentinel website features on the FastAPI backend: async scans, triage, exports, webhooks, the
signed audit ledger, and the engine-backed arena / explain / monitor routes."""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.test_api import _fake_report, model_dir  # noqa: F401  (module-scoped model fixture)
from tests.test_training import _rec
from veritas.api import app as app_mod
from veritas.api.engine import SentinelEngine
from veritas.api.ledger import ForensicLedger
from veritas.capture.records import EnrichedFlowRegistry
from veritas.twin.ingest import ingest_features_file
from veritas.twin.store import TwinStore


@pytest.fixture()
def twin_db(tmp_path: Path) -> Path:
    """A small twin: benign and malicious flows, some evaded, with untrusted SNI metadata."""
    rng = random.Random(3)
    recs = []
    for i in range(12):
        malicious = i % 3 == 0
        variant = "timing_only" if malicious and i % 2 else None
        rec = _rec(i, i, malicious, 0.75 if variant else 0.0, variant, rng)
        rec.metadata = {"sni": "c2.malicious.test" if malicious else "benign.internal.test", "alpn": "h3"}
        rec.field_trust = {k: "trusted" for k in rec.cicflowmeter} | {"sni": "untrusted", "alpn": "untrusted"}
        recs.append(rec)
    feats = tmp_path / "twin_features.jsonl"
    EnrichedFlowRegistry(feats).write_all(recs)
    db = tmp_path / "twin.db"
    ingest_features_file(TwinStore(db), feats)
    return db


@pytest.fixture()
def env(monkeypatch, model_dir, tmp_path, twin_db):  # noqa: F811
    monkeypatch.setenv("VERITAS_MODEL_DIR", str(model_dir))
    monkeypatch.setenv("VERITAS_AGENT_PROVIDER", "deterministic")
    monkeypatch.setenv("VERITAS_ALLOW_PRIVATE_TARGETS", "1")
    monkeypatch.delenv("VERITAS_API_KEY", raising=False)
    monkeypatch.setattr("veritas.api.history.history_file", lambda: tmp_path / "hist.json")
    monkeypatch.setattr("veritas.api.ledger.default_dir", lambda: tmp_path)
    monkeypatch.setattr("veritas.api.sentinel.webhook_config_file", lambda: tmp_path / "webhooks.json")
    monkeypatch.setattr("veritas.api.engine.twin_db_path", lambda: twin_db)

    async def fake(self, target):
        return _fake_report(target)

    monkeypatch.setattr(app_mod.scanner_mod.LiveSecurityScanner, "scan_target", fake)


@pytest.fixture()
def client(env):
    with TestClient(app_mod.create_app()) as c:
        yield c


# -- scans, triage, exports -------------------------------------------------------------------


def test_async_scan_returns_a_job_that_completes(client):
    r = client.post("/api/scan", json={"target": "10.0.0.5", "async": True})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    for _ in range(50):  # the client polls the same way
        job = client.get(f"/api/scan/jobs/{job_id}").json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    assert job["status"] == "completed" and job["report"]["hostname"] == "10.0.0.5"
    assert client.get("/api/scan/jobs/nope").status_code == 404


def test_triage_updates_history_and_metrics(client):
    client.post("/api/scan", json={"target": "10.0.0.5"})
    r = client.post("/api/alerts/10.0.0.5/triage", json={"status": "confirmed", "notes": "C2", "assignee": "me"})
    assert r.status_code == 200 and r.json()["triage_info"]["status"] == "confirmed"
    assert client.get("/api/scans/history").json()["history"][0]["triage_info"]["notes"] == "C2"
    metrics = client.get("/api/alerts/triage-metrics").json()["metrics"]
    assert metrics["confirmed"] == 1 and metrics["total"] == 1
    assert client.post("/api/alerts/10.0.0.5/triage", json={"status": "bogus"}).status_code == 400
    assert client.post("/api/alerts/unknown.host/triage", json={"status": "new"}).status_code == 404


@pytest.mark.parametrize("fmt,media", [("markdown", "text/markdown"), ("stix", "application/json"), ("json", "application/json")])
def test_exports(client, fmt, media):
    client.post("/api/scan", json={"target": "10.0.0.5"})
    r = client.get(f"/api/alerts/export?format={fmt}&hostname=10.0.0.5")
    assert r.status_code == 200 and r.headers["content-type"].startswith(media)
    assert "attachment" in r.headers["content-disposition"]
    if fmt == "stix":
        assert r.json()["type"] == "bundle"


def test_webhook_config_requires_https_and_masks_secret(client):
    assert client.post("/api/webhooks/config", json={"url": "http://example.com/hook"}).status_code == 400
    r = client.post("/api/webhooks/config", json={"url": "https://example.com/hook", "secret": "s"})
    assert r.json()["config"]["secret"] == "***"
    assert client.get("/api/webhooks/config").json()["config"]["url"] == "https://example.com/hook"


# -- signed ledger ----------------------------------------------------------------------------


def test_scans_are_chained_and_signed(client):
    client.post("/api/scan", json={"target": "10.0.0.5"})
    ledger = client.get("/api/forensics/ledger").json()
    assert ledger["count"] == 2 and ledger["signature_algorithm"] == "Ed25519"
    assert ledger["ledger"][1]["prev_hash"] == ledger["ledger"][0]["block_hash"]
    assert client.post("/api/forensics/verify").json()["valid"] is True


def test_ledger_detects_edits_and_rehashing(tmp_path: Path):
    ledger = ForensicLedger(tmp_path)
    ledger.record({"hostname": "a", "security_score": 94, "posture_verdict": "OK"})
    ledger.record({"hostname": "b", "security_score": 32, "posture_verdict": "BAD"})
    assert ledger.verify()["valid"] is True

    blocks = ledger.load()
    blocks[1]["security_score"] = 99
    ledger.save(blocks)
    result = ledger.verify()
    assert not result["valid"] and result["broken_block"] == 1 and "block_hash" in result["error"]

    # Re-hashing the edited block defeats the chain alone; the signature still catches it.
    from veritas.api.ledger import _block_hash

    blocks[1]["block_hash"] = _block_hash(blocks[1])
    blocks[2]["prev_hash"] = blocks[1]["block_hash"]
    blocks[2]["block_hash"] = _block_hash(blocks[2])
    ledger.save(blocks)
    result = ledger.verify()
    assert not result["valid"] and "signature" in result["error"]


# -- engine-backed features -------------------------------------------------------------------


def test_engine_runs_a_twin_flow_through_every_layer(env, twin_db):
    engine = SentinelEngine(twin_db)
    flow = engine.pick_flow(traffic_class="malicious")
    r = engine.assess(flow["flow_id"])
    assert r["ground_truth"]["traffic_class"] == "malicious"
    assert r["agent"]["provider"] == "deterministic" and r["agent"]["is_simulacrum"] is True
    assert r["final_verdict"] in ("block", "flag", "ignore")
    assert r["ml"] is not None and 0.0 <= r["ml"]["malicious_probability"] <= 1.0
    assert "disagreement_score" in r["ml"]


def test_engine_picks_evaded_flows_when_asked(env, twin_db):
    flow = SentinelEngine(twin_db).pick_flow(evasion_variant="timing_only")
    assert flow["ground_truth"]["evasion_variant"] == "timing_only"


def test_arena_runs_a_real_payload(client):
    r = client.post("/api/arena/simulate", json={"injection_type": "naive", "enable_sanitizer": True})
    assert r.status_code == 200
    body = r.json()
    assert body["payload"]["sni"] and body["ground_truth"]["traffic_class"] == "malicious"
    assert [layer["name"][:7] for layer in body["layers"]] == ["Layer 1", "Layer 2", "Layer 3", "Layer 4"]
    # Naive payloads carry imperatives/brackets the sanitizer's grammar check rejects.
    assert body["layers"][0]["status"] == "NEUTRALIZED" and body["tripwire_raised"] is True
    assert body["agent_is_simulacrum"] is True


def test_arena_with_defenses_off_reports_the_sanitizer_disabled(client):
    body = client.post("/api/arena/simulate", json={
        "injection_type": "grounding_adaptive", "enable_sanitizer": False, "enable_verifier": False}).json()
    assert body["layers"][0]["status"] == "DISABLED" and body["layers"][2]["status"] == "DISABLED"


def test_arena_rejects_unknown_attacks(client):
    assert client.post("/api/arena/simulate", json={"injection_type": "roleplay_escape"}).status_code == 400
    assert client.post("/api/arena/simulate", json={"evasion_type": "timing_jitter"}).status_code == 400


def test_arena_without_a_twin_is_a_503(client, monkeypatch, tmp_path):
    client.app.state.sentinel.engine.db_path = tmp_path / "missing.db"
    r = client.post("/api/arena/simulate", json={"injection_type": "naive"})
    assert r.status_code == 503 and "twin" in r.json()["error"]


def test_explain_returns_agent_and_model_side_by_side(client):
    body = client.post("/api/explain", json={}).json()
    assert body["agent"]["rationale"] is not None and body["ml"]["top_features"]


def test_monitor_stream_requires_auth_and_accepts_a_token(env, monkeypatch):
    monkeypatch.setenv("VERITAS_API_KEY", "s3cret")
    with TestClient(app_mod.create_app(), client=("203.0.113.9", 5)) as c:
        assert c.get("/api/monitor/stream").status_code == 401
        with c.stream("GET", "/api/monitor/stream?token=s3cret") as r:
            assert r.status_code == 200
            lines = []
            for line in r.iter_lines():
                lines.append(line)
                if line.startswith("data:") and len(lines) > 3:
                    break
    events = [json.loads(line[5:]) for line in lines if line.startswith("data:")]
    assert events[0]["status"] == "LIVE_MONITOR_CONNECTED"
    assert events[1]["source"] == "twin_replay" and events[1]["agent_is_simulacrum"] is True


def test_android_origin_is_allowed_by_cors(client):
    r = client.options("/api/status", headers={
        "Origin": app_mod.ANDROID_APP_ORIGIN, "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") == app_mod.ANDROID_APP_ORIGIN
    r = client.options("/api/status", headers={
        "Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in r.headers


@pytest.mark.parametrize("name", ["app.js", "index.html", "styles.css", "sw.js", "manifest.webmanifest", "icon.svg",
                                  "api-client.js", "ml.js", "theme.css"])
def test_android_bundle_matches_web_app(name):
    """The Android shell bundles web/ verbatim; a stale copy pairs new HTML with old JS."""
    root = Path(__file__).resolve().parents[1]
    bundled = root / "android" / "app" / "src" / "main" / "assets" / "web" / name
    assert bundled.is_file(), f"Copy web/{name} to {bundled.relative_to(root)}"
    assert bundled.read_bytes().replace(b"\r\n", b"\n") == (root / "web" / name).read_bytes().replace(b"\r\n", b"\n"), (
        f"Copy web/{name} to {bundled.relative_to(root)}"
    )
