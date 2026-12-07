import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, getKey } from '../api'
import { ErrorBox, fmtDate, useAction, useFetch } from '../components/ui'

async function scanAndWait(target: string) {
  const started = await api('/scan', { body: { target, async: true } })
  if (started.report) return started.report
  for (let i = 0; i < 120; i += 1) {
    const { job } = await api(`/scan/jobs/${started.job_id}`)
    if (job.status === 'completed') return job.report
    if (job.status === 'failed') throw new Error(job.error || 'Scan failed.')
    await new Promise((r) => setTimeout(r, 1000))
  }
  throw new Error('The scan is taking too long.')
}

function Report({ r }: { r: any }) {
  const tests = r.tests ?? []
  const failed = tests.filter((t: any) => t.status === 'failed').length
  const tone = r.security_score >= 80 ? 'ok' : r.security_score >= 50 ? 'warn' : 'danger'
  return (
    <div className="stack">
      <div className="card">
        <div className="row" style={{ justifyContent: 'space-between' }}><h2 className="mono" style={{ margin: 0 }}>{r.hostname}</h2><span className={`badge b-${tone}`}>{String(r.posture_verdict ?? '—').toLowerCase()}</span></div>
        <div className="tiles" style={{ marginTop: '1rem' }}>
          <div className="tile"><div className="n">{r.security_score ?? '—'}</div><div className="l">Score out of 100</div></div>
          <div className={`tile ${failed ? 'hot' : ''}`}><div className="n">{failed}/{tests.length}</div><div className="l">Tests failed</div></div>
          <div className="tile"><div className="n">{Math.round(r.scan_duration_ms ?? 0)}</div><div className="l">Milliseconds</div></div>
        </div>
      </div>
      {r.tripwire_event?.triggered && (
        <div className="notice err"><strong>Injection attempt in server metadata.</strong> Field {r.tripwire_event.field}: “{r.tripwire_event.quarantined_text}”. It was quarantined before the AI analyst saw it ({r.tripwire_event.mitre_tag}).</div>
      )}
      <div className="tablewrap">
        <table>
          <thead><tr><th>Status</th><th>Test</th><th>Observed</th><th>How to fix</th></tr></thead>
          <tbody>{tests.map((t: any) => (
            <tr key={t.id}><td><span className={`badge ${t.status === 'passed' ? 'b-ok' : t.status === 'failed' ? 'b-danger' : 'b-neutral'}`}>{t.status}</span></td><td>{t.name}</td><td>{t.observed_value}</td><td>{t.remediation}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  )
}

export default function Scan() {
  const [target, setTarget] = useState('')
  const [consent, setConsent] = useState(false)
  const history = useFetch<any>('/scans/history')
  const scan = useAction<any>()
  const [shown, setShown] = useState<any>(null)
  const report = shown ?? scan.data
  const hasKey = !!getKey()
  return (
    <>
      <div className="page-head"><div><h1>Security scan</h1><p>Probe a host you own: transport, headers and certificates, each finding with its evidence and a fix.</p></div></div>
      <div className="stack">
        {!hasKey && <div className="notice warn">Scanning needs the admin key, so the public site cannot be aimed at someone else's server. Add the key under <Link to="/app/settings">Settings</Link>. Past scans below are open to everyone.</div>}
        <form className="card" onSubmit={(e) => { e.preventDefault(); if (target.trim() && consent) { setShown(null); scan.run(() => scanAndWait(target.trim())).then(history.reload) } }}>
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <label className="f" style={{ flex: '1 1 300px' }}>Target<input className="mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="example.com" /></label>
            <button type="submit" className="btn primary" disabled={!target.trim() || !consent || scan.busy}>{scan.busy ? 'Scanning…' : 'Scan'}</button>
          </div>
          <label className="switch"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} /><span><strong>I own this host or have permission to test it.</strong><small>Private networks are refused and scans are rate-limited.</small></span></label>
        </form>
        {scan.error && <ErrorBox error={scan.error} />}
        {report && <Report r={report} />}
        <div className="card">
          <h2>Recent scans</h2>
          {history.error ? <ErrorBox error={history.error} retry={history.reload} /> : !(history.data?.history ?? []).length ? <p className="muted">No scans yet.</p> : (
            <div className="tablewrap">
              <table>
                <thead><tr><th>Host</th><th>Date</th><th>Verdict</th><th className="num">Score</th></tr></thead>
                <tbody>{history.data.history.map((h: any) => (
                  <tr key={h.scan_timestamp + h.hostname} style={{ cursor: 'pointer' }} onClick={() => setShown(h)}><td className="mono">{h.hostname}</td><td>{fmtDate(h.scan_timestamp)}</td><td>{h.posture_verdict}</td><td className="num">{h.security_score}</td></tr>
                ))}</tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </>
  )
}
