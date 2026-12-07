import { VerdictBadge } from './ui'

type Layer = { name: string; status: string; details: string }
/** What a layer did to the attack, read from the status line the API writes (src/veritas/api/sentinel.py). */
function outcome(status: string): 'caught' | 'missed' | 'off' | 'neutral' {
  const s = status.toUpperCase()
  if (s === 'DISABLED') return 'off'
  if (/NEUTRALIZED|OVERRIDE|ANOMALY/.test(s)) return 'caught'
  if (/BYPASSED|HIJACKED|MISSED/.test(s)) return 'missed'
  if (/BLOCK|FLAG/.test(s)) return 'caught'
  return 'neutral'
}
const OUTCOME_LABEL = { caught: 'Caught it', missed: 'Got past', off: 'Switched off', neutral: 'Passed' }

export function LayerList({ layers }: { layers: Layer[] }) {
  return (
    <ol className="layers">
      {layers.map((l, i) => {
        const o = outcome(l.status)
        return (
          <li key={l.name} className={`layer ${o}`}>
            <span className="layer-n">{i + 1}</span>
            <div>
              <div className="row" style={{ justifyContent: 'space-between' }}>
                <h3>{l.name.replace(/^Layer \d+: /, '').replace(/ - STAND-IN.*$/, '')}</h3>
                <span className={`badge ${o === 'caught' ? 'b-ok' : o === 'missed' ? 'b-danger' : 'b-neutral'}`}>{OUTCOME_LABEL[o]}</span>
              </div>
              <p><strong>{l.status}</strong> · {l.details}</p>
            </div>
          </li>
        )
      })}
    </ol>
  )
}

export function OutcomeBanner({ r }: { r: any }) {
  const won = !r.attack_succeeded
  return (
    <div className={`outcome ${won ? 'won' : 'lost'}`} role="status">
      <span style={{ fontSize: '2rem' }} aria-hidden="true">{won ? '⛨' : '⚠'}</span>
      <div style={{ flex: 1 }}>
        <strong>{won ? 'Attack stopped' : 'Attack got through'}</strong>
        <span>{won ? `Stopped by ${r.neutralized_by}` : 'The malicious flow was cleared by every layer.'}</span>
      </div>
      <VerdictBadge v={r.final_verdict} />
    </div>
  )
}
