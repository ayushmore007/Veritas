import { useState } from 'react'
import { api } from '../api'
import { Count, ErrorBox, featureLabel, Loading, num, PageHead, pct, Ring, useAction, useFetch, VerdictBadge } from '../components/ui'

const rateLine = (r: any) => (r ? `${r.hits} of ${r.total} · 95% interval ${pct(r.ci95?.[0])}–${pct(r.ci95?.[1])}` : '')

function Scores({ rows }: { rows: any[] }) {
  const bad = rows.filter((r) => r.verdict === 'malicious').length
  return (
    <div className="card">
      <h2>{rows.length} flows scored, {bad} malicious</h2>
      <div className="tablewrap">
        <table>
          <thead><tr><th>Flow</th><th>Verdict</th><th className="num">P(malicious)</th><th>Main drivers</th></tr></thead>
          <tbody>{rows.map((r, i) => (
            <tr key={r.flow_id ?? i}>
              <td className="mono">{String(r.flow_id ?? i).slice(0, 10)}</td><td><VerdictBadge v={r.verdict} /></td><td className="num">{num(r.malicious_probability)}</td>
              <td>{(r.top_features ?? []).slice(0, 3).map((f: any) => `${featureLabel(f.feature)} ${f.contribution > 0 ? '+' : ''}${num(f.contribution)}`).join(', ') || r.warning || '—'}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  )
}

export default function Detector() {
  const model = useFetch<any>('/model')
  const score = useAction<any[]>()
  const [json, setJson] = useState('')
  const m = model.data
  const t = m?.clean_test
  const top = (m?.top_features ?? []).slice(0, 10)
  const maxW = Math.max(...top.map((f: any) => f.importance), 0.0001)
  const rings = t ? [
    ['Attacks caught', t.recall?.hits, t.recall?.total],
    ['Benign left alone', (t.false_positive_rate?.total ?? 0) - (t.false_positive_rate?.hits ?? 0), t.false_positive_rate?.total],
    ['Precision', t.precision?.hits, t.precision?.total],
  ] as [string, number, number][] : []
  return (
    <>
      <PageHead title="Flow detector" intro="The trained model that gives a second, independent opinion on every flow, from measured statistics only." />
      {model.loading && !m && <Loading what="the model" />}
      {model.error && <ErrorBox error={model.error} retry={model.reload} />}
      {m && (
        <div className="stack">
          <div className="evi-grid" style={{ marginTop: 0 }}>
            {rings.map(([label, hits, total]) => (
              <div className="evi" key={label}>
                <div className="evi-ringwrap"><Ring pct={total ? hits / total : 0} /><div className="evi-num"><b><Count to={hits} /></b><span>of {total}</span></div></div>
                <h3>{label}</h3>
              </div>
            ))}
          </div>
          <div className="cols">
            <div className="card">
              <h2>Model</h2>
              <dl className="kv">
                <dt>Estimator</dt><dd>{String(m.estimator).replace(/_/g, ' ')} ({m.profile} profile)</dd>
                <dt>Version</dt><dd className="mono">{m.version}</dd>
                <dt>Features</dt><dd>{m.n_features}</dd>
                <dt>Training flows</dt><dd>{m.training_samples} ({m.class_counts?.benign} benign, {m.class_counts?.malicious} malicious)</dd>
                <dt>Threshold</dt><dd>{num(m.threshold, 3)}</dd>
                {t && <><dt>Recall</dt><dd>{pct(t.recall?.value)} · {rateLine(t.recall)}</dd>
                  <dt>False alarms</dt><dd>{pct(t.false_positive_rate?.value, 1)} · {rateLine(t.false_positive_rate)}</dd>
                  <dt>F1 · ROC AUC</dt><dd>{num(t.f1)} · {num(t.roc_auc)}</dd></>}
              </dl>
              <p className="muted" style={{ fontSize: '.85rem', marginBottom: 0 }}>{m.limitations}</p>
            </div>
            <div className="card">
              <h2>Most important features</h2>
              {top.map((f: any, i: number) => (
                <div className="fbar" key={f.feature}><span>{featureLabel(f.feature)}</span><i className={i === 0 ? 'hl' : ''} style={{ width: `${(f.importance / maxW) * 100}%`, animationDelay: `${i * 0.05}s` }} /><span>{f.importance.toFixed(3)}</span></div>
              ))}
            </div>
          </div>
          <div className="card">
            <h2>Against unseen evasion</h2>
            <div className="bars">
              {Object.entries(m.held_out_variants ?? {}).map(([name, v]: [string, any]) => (
                <div className="bar" key={name}><span>{name.replace('_only', '')}</span><i style={{ width: `${(v.detection?.value ?? 0) * 100}%` }} /><span>{v.detection?.hits}/{v.detection?.total}</span></div>
              ))}
            </div>
          </div>
          <div className="card">
            <h2>Score your own traffic</h2>
            <p className="muted" style={{ marginTop: 0 }}>Upload a capture file, or paste flows as JSON (CICFlowMeter feature names). Needs the admin key on the public demo.</p>
            <div className="row">
              <label className="btn">⇪ Upload a capture
                <input type="file" accept=".pcap,.pcapng" hidden onChange={(e) => {
                  const f = e.target.files?.[0]; if (!f) return
                  const form = new FormData(); form.append('file', f)
                  score.run(async () => (await api('/analyze/pcap', { form })).flows ?? [])
                }} />
              </label>
            </div>
            <label className="f" style={{ marginTop: '.8rem' }}>Flows as JSON
              <textarea className="mono" value={json} onChange={(e) => setJson(e.target.value)} placeholder='[{"flow_duration": 7.9, "tot_fwd_pkts": 18, ...}]' />
            </label>
            <button type="button" className="btn primary" style={{ marginTop: '.6rem' }} disabled={!json.trim() || score.busy} onClick={() => score.run(async () => {
              let flows: unknown
              try { flows = JSON.parse(json) } catch { throw new Error('That is not valid JSON.') }
              return (await api('/predict', { body: { flows: Array.isArray(flows) ? flows : [flows] } })).results ?? []
            })}>{score.busy ? 'Scoring…' : 'Score flows'}</button>
          </div>
          {score.error && <ErrorBox error={score.error} />}
          {score.data && <Scores rows={score.data} />}
        </div>
      )}
    </>
  )
}
