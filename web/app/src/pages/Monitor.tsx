import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { openStream } from '../api'
import { clock, Count, PageHead, verdictOf, VerdictBadge } from '../components/ui'

export default function Monitor() {
  const nav = useNavigate()
  const [running, setRunning] = useState(true)
  const [live, setLive] = useState(false)
  const [events, setEvents] = useState<any[]>([])
  useEffect(() => {
    if (!running) { setLive(false); return }
    return openStream((e) => setEvents((xs) => [e, ...xs].slice(0, 120)), setLive)
  }, [running])
  const count = (v: string) => events.filter((e) => verdictOf(e.verdict) === v).length
  const missed = events.filter((e) => e.ground_truth === 'malicious' && verdictOf(e.verdict) === 'clear').length
  const standIn = events.some((e) => e.agent_is_simulacrum)
  return (
    <>
      <PageHead title="Live monitor" intro="Flows replayed from the digital twin through the full defense stack, one every few seconds. Tap a flow to see why it got its verdict.">
        <span className="row" style={{ gap: '.45rem', fontWeight: 700 }}><span className={`live-dot ${live ? '' : 'off'}`} />{live ? 'Live' : running ? 'Connecting…' : 'Paused'}</span>
        <button type="button" className="btn" onClick={() => setRunning(!running)}>{running ? '❚❚ Pause' : '▶ Resume'}</button>
        <button type="button" className="btn" onClick={() => setEvents([])} disabled={!events.length}>Clear</button>
      </PageHead>
      <div className="stack">
        <div className="tiles">
          <div className="tile hot"><div className="n"><Count to={count('block')} /></div><div className="l">Blocked</div></div>
          <div className="tile warm"><div className="n"><Count to={count('flag')} /></div><div className="l">Flagged</div></div>
          <div className="tile"><div className="n" style={{ color: 'var(--ok)' }}><Count to={count('clear')} /></div><div className="l">Cleared</div></div>
          <div className="tile"><div className="n"><Count to={missed} /></div><div className="l">Missed attacks</div></div>
        </div>
        {standIn && <p className="muted" style={{ margin: 0, fontSize: '.88rem' }}>Verdicts here come from the offline stand-in agent; the server has no language model.</p>}
        {!events.length && <div className="card muted">{running ? 'Waiting for the first flow… a sleeping demo server takes up to a minute to wake.' : 'Paused. Press Resume to start the feed.'}</div>}
        <div className="feed">
          {events.map((e) => {
            const miss = e.ground_truth === 'malicious' && verdictOf(e.verdict) === 'clear'
            const p = e.ml_probability ?? 0
            return (
              <button type="button" key={e.event_id} className={`event ${miss ? 'missed' : ''}`} onClick={() => nav(`/app/inspect?flow=${e.flow_id}`)}>
                <VerdictBadge v={e.verdict} />
                <span>
                  <span className="mono">{String(e.flow_id).slice(0, 8)}</span>{' '}
                  {e.mitre_tag && <span className="badge b-neutral">{e.mitre_tag}</span>}{' '}
                  {e.tripwire && <span className="badge b-danger">Tripwire</span>}{' '}
                  {e.verifier_override && <span className="badge b-info">Verifier override</span>}{' '}
                  {miss && <span className="badge b-danger">Missed</span>}
                  <span className="meta" style={{ display: 'block' }}>Lab truth: {e.ground_truth} · claims {e.claims_status} · {clock(e.timestamp)}</span>
                </span>
                <span className="prob" title="Trained detector: probability malicious">
                  <i><b style={{ width: `${p * 100}%`, background: p >= 0.5 ? 'var(--danger)' : 'var(--ok)' }} /></i>{Math.round(p * 100)}%
                </span>
              </button>
            )
          })}
        </div>
      </div>
    </>
  )
}
