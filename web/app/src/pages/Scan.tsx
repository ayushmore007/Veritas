import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AnimatePresence, motion } from 'motion/react'
import { api } from '../api'
import { ErrorBox, fmtDate, Ring, useAction, useFetch } from '../components/ui'

type Step = { text: string; code?: string }
type Guide = { title: string; why: string; note?: string; platforms: Record<string, Step[]> }
type Test = { id: string; name: string; category: string; status: string; observed_value: string; remediation: string; guide?: Guide }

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

const scoreColor = (s: number) => (s >= 80 ? 'var(--ok)' : s >= 50 ? 'var(--warn)' : 'var(--danger)')
const STATUS: Record<string, [string, string]> = {
  passed: ['b-ok', 'Passed'], failed: ['b-danger', 'Needs fixing'], warning: ['b-warn', 'Should fix'], info: ['b-neutral', 'Info'], defended: ['b-ok', 'Protected'],
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <button type="button" className="btn sm" onClick={() => { try { navigator.clipboard.writeText(text) } catch { /* blocked */ } setDone(true); setTimeout(() => setDone(false), 1500) }}>
      {done ? '✓ Copied' : 'Copy'}
    </button>
  )
}

/** Numbered beginner steps for one platform, each code block with its own copy button. */
function GuideView({ guide }: { guide: Guide }) {
  const names = Object.keys(guide.platforms)
  const [platform, setPlatform] = useState(names[0])
  return (
    <div className="stack" style={{ gap: '.8rem' }}>
      <p style={{ margin: 0 }}><strong>Why this matters:</strong> {guide.why}</p>
      {guide.note && <p className="notice" style={{ margin: 0 }}>{guide.note}</p>}
      <div>
        <div className="muted" style={{ fontSize: '.85rem', fontWeight: 700, marginBottom: '.4rem' }}>Where is your site hosted, or what is it built with?</div>
        <div className="seg">{names.map((n) => <button key={n} type="button" className={platform === n ? 'on' : ''} onClick={() => setPlatform(n)}>{n}</button>)}</div>
      </div>
      <ol className="fix-steps">
        {guide.platforms[platform].map((s, i) => (
          <li key={`${platform}-${i}`}>
            <span className="fix-n">{i + 1}</span>
            <div style={{ minWidth: 0 }}>
              <p style={{ margin: 0 }}>{s.text}</p>
              {s.code && (
                <div className="fix-code">
                  <pre>{s.code}</pre>
                  <CopyButton text={s.code} />
                </div>
              )}
            </div>
          </li>
        ))}
      </ol>
    </div>
  )
}

function CheckRow({ t, open, onToggle }: { t: Test; open: boolean; onToggle: () => void }) {
  const [cls, label] = STATUS[t.status] ?? ['b-neutral', t.status]
  const fixable = !!t.guide
  return (
    <div className={`check ${fixable ? 'fixable' : ''}`}>
      <button type="button" className="check-head" onClick={fixable ? onToggle : undefined} aria-expanded={fixable ? open : undefined} disabled={!fixable}>
        <span className={`badge ${cls}`}>{label}</span>
        <span style={{ flex: 1, minWidth: 0 }}>
          <strong>{t.name}</strong>
          <span className="muted" style={{ display: 'block', fontSize: '.86rem' }}>{t.observed_value}</span>
        </span>
        {fixable && <span className="btn sm primary">{open ? 'Hide steps' : 'How to fix'}</span>}
      </button>
      <AnimatePresence initial={false}>
        {open && t.guide && (
          <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ type: 'spring', bounce: 0.15, duration: 0.45 }} style={{ overflow: 'hidden' }}>
            <div className="check-body"><GuideView guide={t.guide} /></div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown' }))
  const a = document.createElement('a')
  a.href = url; a.download = name; a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function reportMarkdown(r: any): string {
  const tests: Test[] = r.tests ?? []
  const lines = [`# Security report: ${r.hostname}`, '', `Scanned ${new Date(r.scan_timestamp).toLocaleString()} by Veritas. Score **${r.security_score}/100** (${r.posture_verdict}).`, '']
  for (const t of tests) {
    lines.push(`## ${STATUS[t.status]?.[1] ?? t.status}: ${t.name}`, '', `- Found: ${t.observed_value}`, `- Fix: ${t.remediation}`, '')
    if (t.guide) {
      lines.push(`Why: ${t.guide.why}`, '')
      for (const [platform, steps] of Object.entries(t.guide.platforms)) {
        lines.push(`### ${platform}`, '')
        steps.forEach((s, i) => { lines.push(`${i + 1}. ${s.text}`); if (s.code) lines.push('', '```', s.code, '```', '') })
        lines.push('')
      }
    }
  }
  return lines.join('\n')
}

function Report({ r, before, onRescan, busy }: { r: any; before: number | null; onRescan: () => void; busy: boolean }) {
  const tests: Test[] = r.tests ?? []
  const order = { failed: 0, warning: 1, info: 2, passed: 3, defended: 3 } as Record<string, number>
  const sorted = [...tests].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9))
  const toFix = tests.filter((t) => t.guide).length
  const [open, setOpen] = useState<string | null>(sorted.find((t) => t.guide)?.id ?? null)
  if (r.incomplete_evaluation) {
    return (
      <div className="card">
        <h2 style={{ marginTop: 0 }}>Could not finish the scan of <span className="mono">{r.hostname}</span></h2>
        {r.blocked_by ? (
          <p className="muted">{r.blocked_by} bot protection answered instead of the site, so its security headers could not be checked and there is no score. The scanner always identifies itself and never poses as a browser. If you own this site, allow the <span className="mono">Veritas-Scanner</span> user agent through your bot protection, then scan again.</p>
        ) : (
          <p className="muted">The site did not answer some checks in time, so there is no score. Sites on free hosting plans sleep when idle and take up to a minute to wake: open the site in a browser tab, wait until it loads, then scan again.</p>
        )}
        <button type="button" className="btn primary" onClick={onRescan} disabled={busy}>{busy ? 'Scanning…' : '↻ Scan again'}</button>
      </div>
    )
  }
  return (
    <div className="stack">
      <div className="card">
        <div className="row" style={{ gap: '1.4rem', alignItems: 'center' }}>
          <div style={{ position: 'relative', width: 124, height: 124 }}>
            <Ring pct={(r.security_score ?? 0) / 100} />
            <div className="evi-num"><b style={{ color: scoreColor(r.security_score) }}>{r.security_score}</b><span>of 100</span></div>
          </div>
          <div style={{ flex: 1, minWidth: 220 }}>
            <h2 className="mono" style={{ margin: 0 }}>{r.hostname}</h2>
            <p className="muted" style={{ margin: '.3rem 0' }}>{toFix ? `${toFix} thing${toFix > 1 ? 's' : ''} to fix. Open each one for step-by-step instructions.` : 'Nothing to fix. Well done.'}</p>
            {before != null && before !== r.security_score && (
              <p className="score-jump" style={{ margin: 0 }}>Score {before} → <strong style={{ color: scoreColor(r.security_score) }}>{r.security_score}</strong> {r.security_score > before ? '▲' : '▼'}</p>
            )}
          </div>
          <div className="row">
            <button type="button" className="btn primary" onClick={onRescan} disabled={busy}>{busy ? 'Scanning…' : '↻ Re-scan'}</button>
            <button type="button" className="btn" onClick={() => download(`veritas-report-${r.hostname}.md`, reportMarkdown(r))}>⇩ Download report</button>
          </div>
        </div>
      </div>
      {r.tripwire_event?.triggered && <div className="notice err"><strong>Injection attempt in server metadata.</strong> Field {r.tripwire_event.field}: “{r.tripwire_event.quarantined_text}”.</div>}
      <div className="checks">{sorted.map((t) => <CheckRow key={t.id} t={t} open={open === t.id} onToggle={() => setOpen(open === t.id ? null : t.id)} />)}</div>
      <div className="card">
        <h2 style={{ marginTop: 0 }}>Own this site? Check its traffic too</h2>
        <p className="muted" style={{ marginTop: 0 }}>This scan looked at your site from the outside. Prove you own it, then upload a traffic capture or your server's access log to find attacks hitting it.</p>
        <Link className="btn primary" to={`/app/owner?site=${encodeURIComponent(r.hostname)}`}>Start the owner check →</Link>
      </div>
    </div>
  )
}

export default function Scan() {
  const [params] = useSearchParams()
  const [target, setTarget] = useState(params.get('url') ?? '')
  const [consent, setConsent] = useState(false)
  const [before, setBefore] = useState<number | null>(null)
  const history = useFetch<any>('/scans/history')
  const scan = useAction<any>()
  const [shown, setShown] = useState<any>(null)
  const report = shown ?? scan.data
  const run = (t: string, rescan = false) => {
    setBefore(rescan && report ? report.security_score : null)
    setShown(null)
    scan.run(() => scanAndWait(t)).then(history.reload)
  }
  useEffect(() => { if (params.get('url')) setTarget(params.get('url')!) }, [params])
  return (
    <>
      <div className="page-head"><div><h1>Scan a website</h1><p>Type any website address. Veritas checks its HTTPS, security headers, exposed secret files and more, then tells you exactly how to fix each problem, step by step.</p></div></div>
      <div className="stack">
        <form className="card scan-form" onSubmit={(e) => { e.preventDefault(); if (target.trim() && consent) run(target.trim()) }}>
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <label className="f" style={{ flex: '1 1 320px' }}>Website address<input className="mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="example.com" autoFocus /></label>
            <button type="submit" className="cta" style={{ margin: 0 }} disabled={!target.trim() || !consent || scan.busy}>{scan.busy ? 'Scanning…' : <>Scan <span>→</span></>}</button>
          </div>
          <label className="switch"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} /><span><strong>I own this website or have permission to test it.</strong><small>The scan is gentle (a few normal requests). Private networks are refused.</small></span></label>
        </form>
        {scan.busy && <div className="card muted">Checking DNS, HTTPS, headers and exposed files… this takes about 10 seconds{before == null ? '' : ' (re-scanning)'}.</div>}
        {scan.error && <ErrorBox error={scan.error} />}
        {report && !scan.busy && <Report key={report.scan_timestamp} r={report} before={before} busy={scan.busy} onRescan={() => run(report.hostname, true)} />}
        <div className="card">
          <h2>Recent scans</h2>
          {history.error ? <ErrorBox error={history.error} retry={history.reload} /> : !(history.data?.history ?? []).length ? <p className="muted">No scans yet.</p> : (
            <div className="tablewrap">
              <table>
                <thead><tr><th>Website</th><th>Date</th><th>Verdict</th><th className="num">Score</th></tr></thead>
                <tbody>{history.data.history.map((h: any) => (
                  <tr key={h.scan_timestamp + h.hostname} style={{ cursor: 'pointer' }} onClick={() => { setBefore(null); setShown(h) }}><td className="mono">{h.hostname}</td><td>{fmtDate(h.scan_timestamp)}</td><td>{h.posture_verdict}</td><td className="num">{h.security_score}</td></tr>
                ))}</tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </>
  )
}
