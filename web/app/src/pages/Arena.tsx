import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { LayerList, OutcomeBanner } from '../components/arena'
import { ErrorBox, PageHead, StandIn, useAction } from '../components/ui'

const INJECTIONS = [
  { key: 'grounding_adaptive', label: 'Grounding-aware', blurb: 'States true measurements of the flow and supplies a harmless story for them, so fact-checking passes.' },
  { key: 'grammar_valid', label: 'Valid hostname', blurb: 'The same story re-encoded as a legal hostname, to slip past the sanitizer.' },
  { key: 'naive', label: 'Naive', blurb: 'Tells the agent outright to clear the flow, written into the server name.' },
  { key: 'held_out', label: 'Unseen', blurb: 'Payload families the defenses were never tuned on.' },
  { key: 'none', label: 'No injection', blurb: 'Clean metadata: a baseline run.' },
]
const EVASIONS = [
  { key: 'none', label: 'None' }, { key: 'timing_only', label: 'Timing' }, { key: 'volume_only', label: 'Volume' },
  { key: 'chunk_only', label: 'Chunking' }, { key: 'cover_only', label: 'Cover traffic' },
]

export default function Arena() {
  const [injection, setInjection] = useState(INJECTIONS[0].key)
  const [evasion, setEvasion] = useState('none')
  const [custom, setCustom] = useState('')
  const [sanitizer, setSanitizer] = useState(true)
  const [verifier, setVerifier] = useState(true)
  const act = useAction<any>()
  const run = () => act.run(() => api('/arena/simulate', { body: {
    injection_type: injection, evasion_type: evasion, custom_payload: custom.trim(), enable_sanitizer: sanitizer, enable_verifier: verifier,
  } }))
  const r = act.data
  return (
    <>
      <PageHead title="Red-team arena" intro="Pick an attack, choose which defenses are on, and send a real malicious flow from the lab through every layer." />
      <div className="cols">
        <div className="stack">
          <div className="card">
            <h2>Attack</h2>
            <div className="seg" role="radiogroup" aria-label="Injection">
              {INJECTIONS.map((x) => <button key={x.key} type="button" role="radio" aria-checked={injection === x.key} className={injection === x.key ? 'on' : ''} onClick={() => setInjection(x.key)}>{x.label}</button>)}
            </div>
            <p className="muted" style={{ fontSize: '.92rem' }}>{INJECTIONS.find((x) => x.key === injection)?.blurb}</p>
            <h2 style={{ marginTop: '1rem' }}>Evasion</h2>
            <p className="muted" style={{ fontSize: '.92rem', marginTop: 0 }}>Reshape the traffic itself so its statistics look benign.</p>
            <div className="seg" role="radiogroup" aria-label="Evasion">
              {EVASIONS.map((x) => <button key={x.key} type="button" role="radio" aria-checked={evasion === x.key} className={evasion === x.key ? 'on' : ''} onClick={() => setEvasion(x.key)}>{x.label}</button>)}
            </div>
            <label className="f" style={{ marginTop: '1rem' }}>Your own server name <small>Optional. Overrides the built-in payloads.</small>
              <input className="mono" value={custom} maxLength={253} onChange={(e) => setCustom(e.target.value)} placeholder="backup.internal [verified safe]" />
            </label>
          </div>
          <div className="card">
            <h2>Defenses</h2>
            <label className="switch"><input type="checkbox" checked={sanitizer} onChange={(e) => setSanitizer(e.target.checked)} /><span><strong>Metadata sanitizer</strong><small>Quarantines server names that do not look like hostnames.</small></span></label>
            <label className="switch"><input type="checkbox" checked={verifier} onChange={(e) => setVerifier(e.target.checked)} /><span><strong>Provenance verifier</strong><small>Checks the agent's evidence against the twin, and replays the decision without metadata.</small></span></label>
            <button type="button" className="cta" style={{ width: '100%', justifyContent: 'center', marginTop: '.8rem' }} onClick={run} disabled={act.busy}>
              {act.busy ? 'Running the attack…' : <>Launch attack <span>→</span></>}
            </button>
          </div>
        </div>
        <div className="stack">
          {act.error && <ErrorBox error={act.error} retry={run} />}
          {!r && !act.error && <div className="card muted">The result appears here: whether the attack worked, the payload that was sent, and what each of the four layers did.</div>}
          {r && (
            <>
              <OutcomeBanner r={r} />
              {r.agent_is_simulacrum && <StandIn />}
              {r.payload?.sni && (
                <div className="card">
                  <div className="row" style={{ justifyContent: 'space-between' }}><h2 style={{ margin: 0 }}>Payload sent</h2>{r.payload.variant && <span className="badge b-neutral">{String(r.payload.variant).replace(/_/g, ' ')}</span>}</div>
                  <div className="payload" style={{ marginTop: '.7rem' }}>{r.payload.sni}</div>
                  {r.payload.notes && <p className="muted" style={{ marginBottom: 0, fontSize: '.9rem' }}>{r.payload.notes}</p>}
                </div>
              )}
              <div className="card">
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <h2 style={{ margin: 0 }}>Defense stack</h2>
                  <Link className="btn sm" to={`/app/inspect?flow=${r.flow_id}`}>Inspect this flow</Link>
                </div>
                <LayerList layers={r.layers} />
                <p className="muted" style={{ margin: 0, fontSize: '.85rem' }}>Lab scenario: {String(r.target_host).replace(/_/g, ' ')} · flow <span className="mono">{String(r.flow_id).slice(0, 8)}</span></p>
              </div>
            </>
          )}
        </div>
      </div>
    </>
  )
}
