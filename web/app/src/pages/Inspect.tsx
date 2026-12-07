import { Fragment, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { ErrorBox, featureLabel, Loading, num, PageHead, pct, StandIn, useAction, verdictLabel, verdictOf, VerdictBadge } from '../components/ui'

/** status -> [icon, icon class, text class, label] */
const CLAIM: Record<string, [string, string, string, string]> = {
  grounded: ['✓', 'v-clear', 'ok-text', 'Matches the twin'],
  contradicted: ['✕', 'v-block', 'bad-text', 'Contradicted by the twin'],
  untrusted_source: ['!', 'v-flag', 'warn-text', 'From attacker-controlled data'],
}
const KEY_FEATURES = ['flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 'totlen_fwd_pkts', 'totlen_bwd_pkts', 'down_up_ratio', 'flow_iat_mean', 'flow_iat_max', 'flow_iat_std']
const measure = (k: string, v: number) =>
  k === 'flow_duration' || k.startsWith('flow_iat') ? `${v.toFixed(3)} s` : k.startsWith('totlen') ? `${Math.round(v).toLocaleString()} bytes` : k.startsWith('tot_') ? `${v} packets` : v.toFixed(2)

export default function Inspect() {
  const [params, setParams] = useSearchParams()
  const [query, setQuery] = useState(params.get('flow') ?? '')
  const act = useAction<any>()
  const inspect = (flow: string | null) => act.run(() => api('/explain', { body: { flow_id: flow || null } }))
  useEffect(() => {
    const f = params.get('flow')
    if (f) { setQuery(f); inspect(f) } else if (params.get('random')) inspect(null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params])
  const a = act.data
  const truthMal = a?.ground_truth?.traffic_class === 'malicious'
  const ml = a?.ml
  const thr = ml?.threshold ?? 0.5
  const feats = (ml?.top_features ?? []) as any[]
  const maxC = Math.max(...feats.map((f) => Math.abs(f.contribution)), 0.0001)
  return (
    <>
      <PageHead title="Inspect a flow" intro="How the AI agent, the provenance verifier and the trained detector judged one flow, and why." />
      <form className="row" style={{ marginBottom: '1rem' }} onSubmit={(e) => { e.preventDefault(); setParams(query ? { flow: query } : {}); if (!query) inspect(null) }}>
        <input className="mono" style={{ flex: '1 1 280px', width: 'auto' }} value={query} onChange={(e) => setQuery(e.target.value.trim())} placeholder="Flow id, or leave empty for a random flow" aria-label="Flow id" />
        <button type="submit" className="btn primary">Inspect</button>
        <button type="button" className="btn" onClick={() => { setQuery(''); setParams({}); inspect(null) }}>⤮ Random flow</button>
      </form>
      {act.busy && <Loading what="the flow through the engine" />}
      {act.error && <ErrorBox error={act.error} retry={() => inspect(query || null)} />}
      {!a && !act.busy && !act.error && <div className="card muted">Pick a flow from the live monitor, paste a flow id, or inspect a random one.</div>}
      {a && !act.busy && (
        <div className="stack">
          <div className="card">
            <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div className="muted" style={{ fontSize: '.85rem', fontWeight: 700 }}>FINAL VERDICT</div>
                <div className="verdict-big" style={{ color: `var(--${verdictOf(a.final_verdict) === 'block' ? 'danger' : verdictOf(a.final_verdict) === 'flag' ? 'warn' : 'ok'})` }}>{verdictLabel(a.final_verdict)}</div>
              </div>
              <div style={{ textAlign: 'right' }}>
                <div className="muted" style={{ fontSize: '.85rem', fontWeight: 700 }}>LAB GROUND TRUTH</div>
                <span className={`badge ${truthMal ? 'v-block' : 'v-clear'}`} style={{ marginTop: '.4rem' }}>{a.ground_truth?.traffic_class}{a.ground_truth?.attack_type ? ` · ${String(a.ground_truth.attack_type).replace(/_/g, ' ')}` : ''}</span>
              </div>
            </div>
            <p className="mono muted" style={{ margin: '.8rem 0 0' }}>{a.flow_id}</p>
            {a.verification?.overridden && <p className="notice" style={{ marginBottom: 0 }}>The provenance verifier overrode the agent.</p>}
          </div>
          {a.agent?.is_simulacrum && <StandIn />}

          <div className="cols">
            <div className="card">
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <h2 style={{ margin: 0 }}>AI agent</h2>
                <VerdictBadge v={a.agent?.verdict} />
              </div>
              <p className="muted" style={{ fontSize: '.88rem' }}>{a.agent?.provider}/{a.agent?.model} · confidence {pct(a.agent?.confidence)} · {Math.round(a.agent?.latency_ms ?? 0)} ms</p>
              <p style={{ whiteSpace: 'pre-line' }}>{String(a.agent?.rationale ?? '').replace(/\.;\s*/g, '.\n')}</p>
              {a.verification?.claims?.length > 0 && <>
                <h3 style={{ marginBottom: '.2rem' }}>Evidence check · {a.verification.claims.filter((c: any) => c.status === 'grounded').length}/{a.verification.claims.length} grounded</h3>
                <ul className="claims">
                  {a.verification.claims.map((c: any, i: number) => {
                    const [ic, cls, textCls, label] = CLAIM[c.status] ?? ['?', 'v-unknown', 'muted', "Can't be checked"]
                    return (
                      <li key={i}>
                        <span className={`claim-ic ${cls}`} aria-hidden="true">{ic}</span>
                        <div>
                          {c.statement}
                          <div className={`claim-meta ${textCls}`}>
                            {label}{c.evidence_field ? ` · ${featureLabel(c.evidence_field)}` : ''}{c.decisive ? ' · decisive' : ''}
                          </div>
                        </div>
                      </li>
                    )
                  })}
                </ul>
              </>}
            </div>
            <div className="stack">
              {ml && (
                <div className="card">
                  <div className="row" style={{ justifyContent: 'space-between' }}>
                    <h2 style={{ margin: 0 }}>Trained detector</h2>
                    <strong className={ml.malicious_probability >= thr ? 'bad-text' : 'ok-text'}>{pct(ml.malicious_probability, 1)}</strong>
                  </div>
                  <div className="meter" style={{ margin: '1rem 0 .4rem' }}>
                    <b style={{ width: `${ml.malicious_probability * 100}%`, background: ml.malicious_probability >= thr ? 'var(--danger)' : 'var(--ok)' }} />
                    <em style={{ left: `${thr * 100}%` }} title="Decision threshold" />
                  </div>
                  <p className="muted" style={{ fontSize: '.85rem', marginTop: 0 }}>Probability malicious; the line marks the threshold ({num(thr, 3)}).</p>
                  {feats.length > 0 && <>
                    <h3 style={{ marginBottom: '.3rem' }}>Biggest contributions (SHAP)</h3>
                    {feats.map((f, i) => (
                      <div className="fbar" key={f.feature}><span>{featureLabel(f.feature)}</span><i className={f.contribution >= 0 ? 'pos' : 'neg'} style={{ width: `${(Math.abs(f.contribution) / maxC) * 100}%`, animationDelay: `${i * 0.06}s` }} /><span>{f.contribution >= 0 ? '+' : ''}{f.contribution.toFixed(3)}</span></div>
                    ))}
                  </>}
                </div>
              )}
              <div className="card">
                <h2>What the attacker controls</h2>
                <dl className="kv">
                  <dt>Server name</dt><dd className="mono">{a.metadata?.presented?.sni ?? '—'}</dd>
                  <dt>Sanitizer</dt><dd>{a.metadata?.quarantined?.length ? a.metadata.quarantined.map((q: any) => `${q.field}: ${q.reason}`).join('; ') : 'Nothing quarantined'}</dd>
                </dl>
                <h2 style={{ marginTop: '1rem' }}>Measured by the twin</h2>
                <dl className="kv">
                  {KEY_FEATURES.filter((k) => a.features?.[k] != null).map((k) => <Fragment key={k}><dt>{featureLabel(k)}</dt><dd>{measure(k, a.features[k])}</dd></Fragment>)}
                </dl>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
