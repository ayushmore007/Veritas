import { Link } from 'react-router-dom'
import { Count, ErrorBox, featureLabel, fmtDate, Loading, PageHead, pct, useFetch } from '../components/ui'

const JUMPS = [
  { to: '/app/monitor', icon: '◉', t: 'Live monitor', d: 'Watch flows get judged as they arrive.' },
  { to: '/app/arena', icon: '⚔', t: 'Red-team arena', d: 'Attack the defender and see which layer holds.' },
  { to: '/app/inspect', icon: '⌕', t: 'Inspect a flow', d: 'Every claim behind one verdict, checked.' },
  { to: '/app/ledger', icon: '⛓', t: 'Forensic ledger', d: 'Re-verify the signed record of verdicts.' },
]

export default function Overview() {
  const status = useFetch<any>('/status')
  const model = useFetch<any>('/model')
  const scans = useFetch<any>('/scans/history')
  if (status.loading && !status.data) return <Loading what="the engine status" />
  if (status.error) return <ErrorBox error={status.error} retry={status.reload} />
  const s = status.data
  const m = model.data
  const t = m?.clean_test
  const heldOut = Object.entries(m?.held_out_variants ?? {}) as [string, any][]
  const top = (m?.top_features ?? []).slice(0, 6)
  const maxW = Math.max(...top.map((f: any) => f.importance), 0.0001)
  const checks = [
    ['Digital twin', s.twin_db_connected], ['Flow detector', s.model_ready],
    ['Provenance verifier', (s.active_preventions ?? []).includes('provenance_grounding_verifier')],
  ] as [string, boolean][]
  return (
    <>
      <PageHead title="Overview" intro={`${s.engine} ${s.version ? `v${s.version}` : ''}. ${s.public_demo ? 'Public demo: reading and simulating need no key.' : ''}`}>
        <span className="row" style={{ gap: '.45rem', fontWeight: 700 }}><span className={`live-dot ${s.status === 'online' ? '' : 'off'}`} />{s.status === 'online' ? 'Engine online' : 'Engine offline'}</span>
      </PageHead>
      <div className="stack">
        <div className="tiles">
          {checks.map(([label, ok]) => (
            <div className={`tile ${ok ? '' : 'hot'}`} key={label}>
              <div className="n" style={{ color: ok ? 'var(--ok)' : 'var(--danger)' }}>{ok ? '✓' : '✕'}</div>
              <div className="l">{label}</div>
            </div>
          ))}
          {t && <>
            <div className="tile"><div className="n"><Count to={(t.recall?.value ?? 0) * 100} />%</div><div className="l">Attacks caught ({t.recall?.hits}/{t.recall?.total})</div></div>
            <div className="tile warm"><div className="n"><Count to={(t.false_positive_rate?.value ?? 0) * 100} digits={1} />%</div><div className="l">False alarms ({t.false_positive_rate?.hits}/{t.false_positive_rate?.total})</div></div>
            <div className="tile"><div className="n"><Count to={t.f1 ?? 0} digits={2} /></div><div className="l">F1 on {t.n} test flows</div></div>
          </>}
        </div>

        <div className="cols">
          {m && (
            <div className="card">
              <h2>What the detector looks at</h2>
              <p className="muted" style={{ marginTop: 0, fontSize: '.9rem' }}>{String(m.estimator).replace(/_/g, ' ')} · {m.n_features} features · trained on {m.training_samples} flows</p>
              {top.map((f: any, i: number) => (
                <div className="fbar" key={f.feature}><span>{featureLabel(f.feature)}</span><i className={i === 0 ? 'hl' : ''} style={{ width: `${(f.importance / maxW) * 100}%`, animationDelay: `${i * 0.06}s` }} /><span>{f.importance.toFixed(3)}</span></div>
              ))}
            </div>
          )}
          {heldOut.length > 0 && (
            <div className="card">
              <h2>Against unseen evasion</h2>
              <p className="muted" style={{ marginTop: 0, fontSize: '.9rem' }}>Share of reshaped attacks still caught, for evasion styles kept out of training.</p>
              <div className="bars">
                {heldOut.map(([name, v]) => (
                  <div className="bar" key={name}><span>{name.replace('_only', '').replace(/^\w/, (c) => c.toUpperCase())}</span><i style={{ width: `${(v.detection?.value ?? 0) * 100}%` }} /><span>{v.detection?.hits}/{v.detection?.total}</span></div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="grid2">
          {JUMPS.map((j) => (
            <Link key={j.to} to={j.to} className="tile" style={{ display: 'grid', gap: '.3rem' }}>
              <span style={{ fontSize: '1.5rem', color: 'var(--hl)' }} aria-hidden="true">{j.icon}</span>
              <strong>{j.t}</strong>
              <span className="muted" style={{ fontSize: '.9rem' }}>{j.d}</span>
            </Link>
          ))}
        </div>

        {(scans.data?.history ?? []).length > 0 && (
          <div className="card">
            <h2>Recent scans</h2>
            <div className="tablewrap">
              <table>
                <thead><tr><th>Host</th><th>Date</th><th className="num">Score</th><th>Posture</th></tr></thead>
                <tbody>
                  {scans.data.history.slice(0, 6).map((h: any) => (
                    <tr key={h.scan_timestamp + h.hostname}><td className="mono">{h.hostname}</td><td>{fmtDate(h.scan_timestamp)}</td><td className="num">{h.security_score}</td><td>{h.posture_verdict}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
        {t && <p className="muted" style={{ fontSize: '.85rem', margin: 0 }}>Detector numbers are on {t.n} held-out lab flows, recall interval {pct(t.recall?.ci95?.[0])}–{pct(t.recall?.ci95?.[1])}. Lab traffic, not production.</p>}
      </div>
    </>
  )
}
