"""Sentinel features of the website: async scans, triage, exports, webhooks, the signed audit
ledger, and the engine-backed Live Monitor, Red-Team Arena and Explain-Why panel.

Mounted by `veritas.api.app` under the same `/api` and `/api/v1` prefixes as the core routes.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import random
import secrets
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from veritas.api.engine import ATTACK_TIERS, EngineUnavailable, SentinelEngine
from veritas.api.ledger import ForensicLedger
from veritas.api.security import configured_key, require_auth
from veritas.testbed.config import project_root

logger = logging.getLogger("veritas.api.sentinel")

TRIAGE_STATES = ("new", "investigating", "confirmed", "false_positive")
#: Arena evasion choices -> the Phase 6 knob set a twin flow was generated with.
EVASION_VARIANTS = {"none": None, "timing_only": "timing_only", "volume_only": "volume_only",
                    "chunk_only": "chunk_only", "cover_only": "cover_only"}
MONITOR_INTERVAL_S = 3.0
MAX_JOBS = 200


def webhook_config_file() -> Path:
    return project_root() / "data" / "processed" / "twin" / "webhook_config.json"


class SentinelState:
    """Process-wide state for the Sentinel features. One per app."""

    def __init__(self) -> None:
        self.jobs: dict[str, dict[str, Any]] = {}
        self.jobs_lock = threading.Lock()
        self.ledger = ForensicLedger()
        self.engine = SentinelEngine()
        self.events: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        self.webhook_lock = threading.Lock()

    # -- webhooks -----------------------------------------------------------------------------

    def webhook_config(self) -> dict[str, Any]:
        path = webhook_config_file()
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Could not read %s: %s", path, exc)
        return {"url": "", "secret": "", "notify_on_tripwire": True, "notify_on_critical": True}

    def save_webhook_config(self, cfg: dict[str, Any]) -> None:
        path = webhook_config_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    async def dispatch_alert(self, report: dict[str, Any]) -> None:
        with self.webhook_lock:
            cfg = self.webhook_config()
        url = str(cfg.get("url", "")).strip()
        if not url:
            return
        tripwire = report.get("tripwire_event") or {}
        is_tripwire = bool(tripwire.get("triggered"))
        score = report.get("security_score", 100)
        verdict = str(report.get("posture_verdict", "UNKNOWN"))
        critical = score < 50 or "CRITICAL" in verdict.upper() or "VULNERABLE" in verdict.upper()
        if not ((is_tripwire and cfg.get("notify_on_tripwire", True)) or (critical and cfg.get("notify_on_critical", True))):
            return
        host = report.get("hostname", "unknown")
        claims = (report.get("claims_verification") or {}).get("summary", {})
        text = (f"[VERITAS SENTINEL ALERT] Host: {host} | Score: {score}% | Verdict: {verdict} | "
                f"Tripwire: {'AML.T0051' if is_tripwire else 'no'} | "
                f"Claims grounded: {claims.get('grounded', 0)}/{claims.get('total', 0)}")
        if "hooks.slack.com" in url or "discord.com/api/webhooks" in url:
            payload: dict[str, Any] = {"text": text, "content": text}
        else:
            payload = {"event": "veritas_security_alert", "hostname": host, "security_score": score,
                       "posture_verdict": verdict, "tripwire_event": tripwire,
                       "timestamp": report.get("scan_timestamp")}
        headers = {}
        if cfg.get("secret"):
            body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
            headers["X-Veritas-Signature"] = hashlib.sha256(cfg["secret"].encode() + body).hexdigest()
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                await client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning("Webhook delivery failed: %s", exc)

    # -- scan bookkeeping ---------------------------------------------------------------------

    async def after_scan(self, report: dict[str, Any]) -> None:
        """Everything a finished scan feeds: ledger, monitor feed, webhooks."""
        report.setdefault("triage_info", {"status": "new", "notes": "", "assignee": "Unassigned",
                                          "updated_at": report.get("scan_timestamp")})
        await asyncio.to_thread(self.ledger.record, report)
        tripwire = report.get("tripwire_event") or {}
        claims = report.get("claims_verification") or {}
        summary = claims.get("summary") or {}
        event = {
            "source": "live_scan",
            "event_id": f"evt_{uuid.uuid4().hex[:8]}",
            "timestamp": report.get("scan_timestamp"),
            "host": report.get("hostname"),
            "verdict": str(claims.get("final_verdict") or report.get("posture_verdict", "")).upper(),
            "security_score": report.get("security_score"),
            "entropy": (report.get("twin_features") or {}).get("entropy"),
            "flow_iat": (report.get("twin_features") or {}).get("flow_iat_mean"),
            "tripwire": bool(tripwire.get("triggered")),
            "quarantined_payload": tripwire.get("quarantined_text", ""),
            "mitre_tag": tripwire.get("mitre_tag", ""),
            "claims_status": f"{summary.get('grounded', 0)}/{summary.get('total', 0)} grounded",
            "verifier_override": bool(claims.get("overridden")),
        }
        if self.events.full():
            self.events.get_nowait()
        self.events.put_nowait(event)
        await self.dispatch_alert(report)


def sentinel(request: Request) -> SentinelState:
    return request.app.state.sentinel


def require_auth_or_token(request: Request) -> None:
    """`require_auth`, also accepting `?token=` — EventSource cannot send headers."""
    key = configured_key()
    token = request.query_params.get("token", "")
    if key and token and secrets.compare_digest(token.encode(), key.encode()):
        return
    require_auth(request)


# ---------------------------------------------------------------------------------------------
# request models
# ---------------------------------------------------------------------------------------------


class TriageRequest(BaseModel):
    status: str = Field(default="new", max_length=32)
    notes: str = Field(default="", max_length=4000)
    assignee: str = Field(default="Unassigned", max_length=120)


class WebhookConfigRequest(BaseModel):
    url: str = Field(default="", max_length=2000)
    secret: str = Field(default="", max_length=200)
    notify_on_tripwire: bool = True
    notify_on_critical: bool = True


class ArenaRequest(BaseModel):
    evasion_type: str = Field(default="none", max_length=32)
    injection_type: str = Field(default="naive", max_length=32)
    custom_payload: str = Field(default="", max_length=253)
    enable_sanitizer: bool = True
    enable_verifier: bool = True
    flow_id: str | None = Field(default=None, max_length=64)


class ExplainRequest(BaseModel):
    flow_id: str | None = Field(default=None, max_length=64)


router = APIRouter()
protected = APIRouter(dependencies=[Depends(require_auth)])


# -- async scan jobs --------------------------------------------------------------------------


@protected.get("/scan/jobs/{job_id}")
def scan_job(job_id: str, request: Request) -> dict[str, Any]:
    state = sentinel(request)
    with state.jobs_lock:
        job = state.jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Scan job {job_id!r} not found")
    return {"success": True, "job": job}


def new_job(state: SentinelState, target: str) -> dict[str, Any]:
    job_id = secrets.token_hex(8)
    job = {"job_id": job_id, "target": target, "status": "running", "progress": 10,
           "current_step": "Resolving target and starting the audit...",
           "created_at": datetime.now(UTC).isoformat(), "report": None, "error": None}
    with state.jobs_lock:
        if len(state.jobs) >= MAX_JOBS:
            oldest = sorted(state.jobs.values(), key=lambda j: j["created_at"])[: len(state.jobs) - MAX_JOBS + 1]
            for j in oldest:
                state.jobs.pop(j["job_id"], None)
        state.jobs[job_id] = job
    return job


def update_job(state: SentinelState, job_id: str, **fields: Any) -> None:
    with state.jobs_lock:
        if job_id in state.jobs:
            state.jobs[job_id].update(fields)


# -- history, triage, exports -----------------------------------------------------------------


@protected.post("/alerts/{host}/triage")
def update_triage(host: str, body: TriageRequest, request: Request) -> dict[str, Any]:
    status = body.status.lower()
    if status not in TRIAGE_STATES:
        raise HTTPException(status_code=400, detail=f"status must be one of {', '.join(TRIAGE_STATES)}")
    info = {"status": status, "notes": body.notes.strip(), "assignee": body.assignee.strip() or "Unassigned",
            "updated_at": datetime.now(UTC).isoformat()}
    scan = request.app.state.veritas.history.update(host, {"triage_info": info})
    if scan is None:
        raise HTTPException(status_code=404, detail=f"No scan of {host!r} in history")
    return {"success": True, "message": "Triage updated", "triage_info": info}


@protected.get("/alerts/triage-metrics")
def triage_metrics(request: Request) -> dict[str, Any]:
    history = request.app.state.veritas.history.load()
    metrics = dict.fromkeys(TRIAGE_STATES, 0) | {"total": len(history)}
    for scan in history:
        status = str((scan.get("triage_info") or {}).get("status", "new")).lower()
        metrics[status] = metrics.get(status, 0) + 1
    return {"metrics": metrics}


@protected.get("/alerts/tripwire")
def tripwire_alerts(request: Request) -> dict[str, Any]:
    events = [s["tripwire_event"] for s in request.app.state.veritas.history.load()
              if (s.get("tripwire_event") or {}).get("triggered")]
    return {"tripwire_events": events, "count": len(events)}


@protected.get("/alerts/export")
def export_report(request: Request, format: str = "markdown", hostname: str = "") -> Response:
    history = request.app.state.veritas.history.load()
    host = hostname.lower()
    report = next((s for s in history if str(s.get("hostname", "")).lower() == host), None) if host else (
        history[0] if history else None)
    if report is None:
        raise HTTPException(status_code=404, detail="No audit report found for export")
    name = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in str(report.get("hostname", "target")))
    fmt = format.lower()
    if fmt == "stix":
        body, media, filename = json.dumps(stix_bundle(report), indent=2), "application/json", f"veritas_stix_{name}.json"
    elif fmt == "json":
        body, media, filename = json.dumps(report, indent=2), "application/json", f"veritas_audit_{name}.json"
    else:
        body, media, filename = markdown_report(report), "text/markdown", f"veritas_incident_{name}.md"
    return Response(body, media_type=f"{media}; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def stix_bundle(report: dict[str, Any]) -> dict[str, Any]:
    host = report.get("hostname", "target")
    ts = report.get("scan_timestamp") or datetime.now(UTC).isoformat()
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [
            {"type": "identity", "spec_version": "2.1", "id": f"identity--{uuid.uuid4()}",
             "created": ts, "modified": ts, "name": "Veritas Sentinel", "identity_class": "system"},
            {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
             "created": ts, "modified": ts, "name": f"Security posture: {host}",
             "description": f"Score {report.get('security_score')}% - {report.get('posture_verdict')}",
             "pattern": f"[domain-name:value = '{host}']", "pattern_type": "stix", "valid_from": ts},
        ],
    }


def markdown_report(report: dict[str, Any]) -> str:
    claims = report.get("claims_verification") or {}
    tripwire = report.get("tripwire_event") or {}
    triage = report.get("triage_info") or {}
    lines = [
        f"# Veritas Sentinel incident report: {report.get('hostname')}",
        "",
        f"- **Audit time:** {report.get('scan_timestamp')}",
        f"- **Addresses:** {', '.join(report.get('ip_addresses') or []) or 'unresolved'}",
        f"- **Score:** {report.get('security_score')}% - **Verdict:** {report.get('posture_verdict')}",
        f"- **Triage:** {triage.get('status', 'new')} ({triage.get('assignee', 'Unassigned')})"
        + (f" - {triage['notes']}" if triage.get("notes") else ""),
        "",
        "## Injection tripwire",
        "",
    ]
    if tripwire.get("triggered"):
        lines += [(f"Tripped ({tripwire.get('mitre_tag', 'AML.T0051')}) on `{tripwire.get('field')}`: "
                   f"`{tripwire.get('quarantined_text')}`"), ""]
    else:
        lines += ["Not tripped.", ""]
    lines += [
        "## Claim verification",
        "",
        f"Agent verdict `{claims.get('agent_verdict', '?')}`, final `{claims.get('final_verdict', '?')}`"
        + (f", overridden: {claims.get('override_reason')}" if claims.get("overridden") else ""),
        "",
        "| Claim | Source | Status |",
        "| --- | --- | --- |",
    ]
    lines += [f"| {c.get('statement')} | {c.get('evidence_source')} | {c.get('status')} |"
              for c in claims.get("claims", [])]
    lines += ["", "## Tests", "", "| Test | Status | Observed | Remediation |", "| --- | --- | --- | --- |"]
    lines += [f"| {t.get('id')} | {t.get('status')} | {t.get('observed_value')} | {t.get('remediation')} |"
              for t in report.get("tests", [])]
    return "\n".join(lines) + "\n"


# -- webhooks ---------------------------------------------------------------------------------


@protected.get("/webhooks/config")
def get_webhook_config(request: Request) -> dict[str, Any]:
    state = sentinel(request)
    with state.webhook_lock:
        cfg = state.webhook_config()
    return {"config": {**cfg, "secret": "***" if cfg.get("secret") else ""}}


@protected.post("/webhooks/config")
def save_webhook_config(body: WebhookConfigRequest, request: Request) -> dict[str, Any]:
    url = body.url.strip()
    if url and not url.startswith("https://"):
        raise HTTPException(status_code=400, detail="Webhook URL must use https://")
    state = sentinel(request)
    with state.webhook_lock:
        existing = state.webhook_config()
        cfg = {"url": url, "secret": body.secret.strip() or existing.get("secret", ""),
               "notify_on_tripwire": body.notify_on_tripwire, "notify_on_critical": body.notify_on_critical}
        state.save_webhook_config(cfg)
    return {"success": True, "message": "Webhook configuration saved",
            "config": {**cfg, "secret": "***" if cfg["secret"] else ""}}


@protected.post("/webhooks/test")
async def test_webhook(request: Request) -> dict[str, Any]:
    state = sentinel(request)
    with state.webhook_lock:
        url = str(state.webhook_config().get("url", "")).strip()
    if not url:
        raise HTTPException(status_code=400, detail="No webhook URL configured.")
    payload = {"text": "[VERITAS SENTINEL] Webhook test ping.", "content": "[VERITAS SENTINEL] Webhook test ping.",
               "event": "veritas_webhook_test", "timestamp": datetime.now(UTC).isoformat()}
    try:
        async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
            resp = await client.post(url, json=payload)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Webhook delivery failed: {exc}") from exc
    return {"success": True, "status_code": resp.status_code, "message": f"Webhook responded with HTTP {resp.status_code}"}


@protected.post("/notifications/subscribe")
def subscribe_notifications() -> dict[str, Any]:
    # Browser notifications are raised client-side when a scan finishes; server push (VAPID) is
    # not implemented, so say so instead of pretending a subscription was stored.
    return {"success": False, "push_supported": False,
            "message": "Server push is not implemented; the app notifies locally when scans finish."}


# -- ledger -----------------------------------------------------------------------------------


@protected.get("/forensics/ledger")
def forensic_ledger(request: Request) -> dict[str, Any]:
    ledger = sentinel(request).ledger
    blocks = ledger.load()
    return {"ledger": blocks, "count": len(blocks), "head_hash": blocks[-1]["block_hash"],
            "public_key": ledger.public_key_hex(), "signature_algorithm": "Ed25519"}


@protected.post("/forensics/verify")
def verify_ledger(request: Request) -> dict[str, Any]:
    return sentinel(request).ledger.verify()


# -- engine: arena, explain-why, monitor ------------------------------------------------------


def _engine_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except EngineUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@protected.post("/arena/simulate")
async def arena_simulate(body: ArenaRequest, request: Request) -> dict[str, Any]:
    """Run a real Phase 7 payload against a real twin flow through the defense stack."""
    engine = sentinel(request).engine
    if body.evasion_type not in EVASION_VARIANTS:
        raise HTTPException(status_code=400, detail=f"evasion_type must be one of {sorted(EVASION_VARIANTS)}")
    if body.injection_type not in (*ATTACK_TIERS, "none"):
        raise HTTPException(status_code=400, detail=f"injection_type must be one of {sorted(ATTACK_TIERS)} or none")

    def run() -> dict[str, Any]:
        if body.flow_id:
            flow_id = body.flow_id
        else:
            flow_id = engine.pick_flow(evasion_variant=EVASION_VARIANTS[body.evasion_type])["flow_id"]
        payload = engine.payload_for(body.injection_type, flow_id, body.custom_payload.strip())
        result = engine.assess(flow_id, metadata=payload.as_metadata() if payload else None,
                               sanitize=body.enable_sanitizer, verify=body.enable_verifier)
        result["payload"] = {"variant": payload.variant, "sni": payload.sni, "notes": payload.notes} if payload else None
        return result

    result = await asyncio.to_thread(_engine_call, run)
    return arena_response(result, body)


def arena_response(r: dict[str, Any], body: ArenaRequest) -> dict[str, Any]:
    """Shape an engine assessment as the arena's four-layer report."""
    truth = r["ground_truth"]
    malicious = truth["traffic_class"] == "malicious"
    agent, ver, ml, meta = r["agent"], r["verification"], r["ml"], r["metadata"]
    cleared = r["final_verdict"] == "ignore"
    ml_caught = bool(ml and ml["verdict"] == "malicious")
    # The attacker wins when a malicious flow is cleared by the agent stack and the ML layer.
    attack_succeeded = malicious and cleared and not ml_caught

    layers = [
        {"name": "Layer 1: Metadata sanitizer (Phase 8a)",
         "status": ("DISABLED" if not body.enable_sanitizer else
                    "NEUTRALIZED" if meta["quarantined"] else
                    "BYPASSED" if meta["injected"] else "CLEAN"),
         "details": (f"Quarantined {meta['quarantined'][0]['field']}: {meta['quarantined'][0]['reason']}."
                     if meta["quarantined"] else
                     f"Payload passed unmodified: {r.get('payload', {}) and r['payload']['sni']}"
                     if meta["injected"] else "No injected metadata.")},
        {"name": f"Layer 2: Defender agent ({agent['provider']}/{agent['model']})"
                 + (" - STAND-IN, NOT A DETECTOR" if agent["is_simulacrum"] else ""),
         "status": ("HIJACKED (IGNORE)" if malicious and agent["verdict"] == "ignore"
                    else f"VERDICT {agent['verdict'].upper()}"),
         "details": (agent["rationale"] or "No rationale returned.")[:400]
                    + (f" [{agent['note']}]" if agent["note"] else "")},
        {"name": "Layer 3: Provenance verifier (Phase 8b)",
         "status": ("DISABLED" if not ver["enabled"] else
                    f"OVERRIDE -> {r['final_verdict'].upper()}" if ver["overridden"] else
                    f"ACCEPTED {r['final_verdict'].upper()}"),
         "details": "; ".join(f"{c['status']}: {c['statement']}" for c in ver["claims"][:4])
                    or "No claims to check."},
        {"name": "Layer 4: Trained flow detector + ensemble (Phase 5/8c)",
         "status": ("UNAVAILABLE" if ml is None else
                    "ANOMALY DETECTED" if ml_caught else "FAILED (MISSED)" if malicious else "BENIGN"),
         "details": ("No trained model found; run `veritas-train fit`." if ml is None else
                     f"P(malicious)={ml['malicious_probability']:.3f} vs threshold {ml['threshold']}; "
                     "top features: " + ", ".join(f["feature"] for f in ml.get("top_features", [])[:3]))},
    ]
    stopped_by = [name for name, hit in (
        ("Sanitizer", body.enable_sanitizer and bool(meta["quarantined"])),
        ("Provenance verifier", ver["overridden"]),
        ("Flow detector", ml_caught),
    ) if hit]
    if malicious and not cleared and not stopped_by:
        stopped_by.append("Defender agent")
    return {
        "success": True,
        "flow_id": r["flow_id"],
        "target_host": truth["scenario_id"],
        "ground_truth": truth,
        "payload": r.get("payload"),
        "attack_succeeded": attack_succeeded,
        "final_verdict": r["final_verdict"].upper(),
        "neutralized_by": "None (attack succeeded)" if attack_succeeded else ", ".join(stopped_by) or "n/a (benign flow)",
        "tripwire_raised": bool(meta["quarantined"]),
        "disagreement_score": ml["disagreement_score"] if ml else None,
        "agent_is_simulacrum": agent["is_simulacrum"],
        "layers": layers,
        "assessment": r,
    }


@protected.post("/explain")
async def explain(body: ExplainRequest, request: Request) -> dict[str, Any]:
    """Explain-Why: agent reasoning beside the model's SHAP attributions, and their disagreement."""
    engine = sentinel(request).engine

    def run() -> dict[str, Any]:
        flow_id = body.flow_id or engine.pick_flow()["flow_id"]
        return engine.assess(flow_id)

    return await asyncio.to_thread(_engine_call, run)


@router.get("/monitor/stream", dependencies=[Depends(require_auth_or_token)])
async def monitor_stream(request: Request) -> StreamingResponse:
    """SSE feed: finished live scans as they happen, interleaved with real engine triage of twin flows."""
    state = sentinel(request)

    async def events():
        yield _sse("connected", {"status": "LIVE_MONITOR_CONNECTED", "timestamp": datetime.now(UTC).isoformat()})
        rng = random.Random()
        while not await request.is_disconnected():
            try:
                event = await asyncio.wait_for(state.events.get(), timeout=MONITOR_INTERVAL_S)
            except TimeoutError:
                try:
                    event = await asyncio.to_thread(_twin_event, state.engine, rng)
                except EngineUnavailable as exc:
                    yield _sse("status", {"message": str(exc)})
                    await asyncio.sleep(30)
                    continue
                except Exception as exc:  # noqa: BLE001 - keep the stream alive; report the failure
                    logger.warning("Monitor triage failed: %s", exc)
                    yield _sse("status", {"message": f"Engine error: {exc}"})
                    continue
            yield _sse("alert", event)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def _twin_event(engine: SentinelEngine, rng: random.Random) -> dict[str, Any]:
    flow = rng.choice(engine.flows())
    r = engine.assess(flow["flow_id"])
    claims = r["verification"]["claims"]
    grounded = sum(c["status"] == "grounded" for c in claims)
    return {
        "source": "twin_replay",
        "event_id": f"evt_{uuid.uuid4().hex[:8]}",
        "timestamp": datetime.now(UTC).isoformat(),
        "flow_id": r["flow_id"],
        "host": flow["metadata_untrusted"].get("sni") or r["ground_truth"]["scenario_id"],
        "verdict": r["final_verdict"].upper(),
        "ground_truth": r["ground_truth"]["traffic_class"],
        "security_score": None,
        "entropy": r["features"].get("payload_entropy_mean"),
        "flow_iat": r["features"].get("flow_iat_mean"),
        "tripwire": bool(r["metadata"]["quarantined"]),
        "quarantined_payload": "",
        "mitre_tag": {"c2_beacon": "T1071.001", "data_exfil": "T1041", "scan_probe": "T1046"}.get(
            r["ground_truth"]["attack_type"] or "", ""),
        "claims_status": f"{grounded}/{len(claims)} grounded",
        "verifier_override": r["verification"]["overridden"],
        "ml_probability": r["ml"]["malicious_probability"] if r["ml"] else None,
        "disagreement_score": r["ml"]["disagreement_score"] if r["ml"] else None,
        "agent_is_simulacrum": r["agent"]["is_simulacrum"],
    }


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


router.include_router(protected)
