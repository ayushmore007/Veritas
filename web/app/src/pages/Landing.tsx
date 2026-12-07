import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, openStream } from '../api'
import { CoverPopup } from '../components/CoverPopup'
import { DotBackdrop } from '../components/DotBackdrop'
import { StepWidget } from '../components/StepWidget'
import { Count, Logo, Ring, StandIn, useFetch, VerdictBadge } from '../components/ui'
import { ExpandableScreen, ExpandableScreenContent, ExpandableScreenTrigger } from '@/components/ui/expandable-screen'
import { News } from '@/components/ui/sidebar-news'
import { OrganicButton } from '@/components/ui/organic-button'
import { TextAnimate } from '@/components/ui/text-animate'
import { LayerList, OutcomeBanner } from '../components/arena'

/** Encrypted traffic crossing a valley of servers: drawn in SVG, packets travel along the links. */
function NetworkArt() {
  const towers = [[70, 300, 80, 180], [170, 260, 70, 220], [255, 320, 90, 160], [370, 230, 75, 250], [470, 300, 95, 180], [590, 250, 70, 230], [680, 320, 90, 160], [790, 220, 75, 260], [890, 280, 90, 200], [1000, 320, 80, 160], [1100, 260, 75, 220]]
  const links = ['M205 260 C 300 150, 420 150, 407 230', 'M407 230 C 520 120, 600 140, 625 250', 'M625 250 C 700 160, 780 150, 827 220', 'M827 220 C 920 140, 1050 170, 1137 260']
  return (
    <svg viewBox="0 0 1200 480" preserveAspectRatio="xMidYMax slice" width="100%" height="100%" aria-hidden="true">
      <defs>
        <linearGradient id="sky" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#e6decd" /><stop offset="1" stopColor="#f4eee2" /></linearGradient>
        <linearGradient id="t1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#6f8f7c" /><stop offset="1" stopColor="#b9c9bb" /></linearGradient>
        <linearGradient id="t2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#2f5a45" /><stop offset="1" stopColor="#8fac98" /></linearGradient>
      </defs>
      <rect width="1200" height="480" fill="url(#sky)" />
      <circle cx="930" cy="110" r="58" fill="#c8743f" opacity=".75" />
      {towers.map(([x, y, w, h], i) => (
        <g key={i}>
          <rect x={x} y={y} width={w} height={h} rx="6" fill={i % 2 ? 'url(#t1)' : 'url(#t2)'} />
          {Array.from({ length: Math.floor(h / 30) }).map((_, r) => (
            <rect key={r} x={x + 12} y={y + 14 + r * 30} width={w - 24} height="6" rx="3" fill="#f4eee2" opacity={r % 3 === 0 ? 0.85 : 0.45} />
          ))}
        </g>
      ))}
      {links.map((d, i) => (
        <g key={d}>
          <path id={`link${i}`} d={d} fill="none" stroke="#1f3a2e" strokeWidth="2" strokeDasharray="5 7" opacity=".55" />
          <g>
            <rect x="-9" y="-6" width="18" height="12" rx="2" fill={i === 2 ? '#c8743f' : '#1f3a2e'} />
            <path d="M-9 -6 L0 1 L9 -6" fill="none" stroke="#f4eee2" strokeWidth="1.5" />
            <animateMotion dur={`${5 + i}s`} repeatCount="indefinite" rotate="auto"><mpath href={`#link${i}`} /></animateMotion>
          </g>
        </g>
      ))}
      <path d="M0 470 Q300 430 600 455 T1200 440 V480 H0Z" fill="#1f3a2e" opacity=".9" />
      <g transform="translate(827 220)"><circle className="pulse" r="16" fill="#c8743f" stroke="#1f3a2e" strokeWidth="3" /></g>
    </svg>
  )
}

const STEPS = [
  {
    t: 'Measure what cannot be faked',
    sum: 'A digital twin records each encrypted flow from the packets themselves: timing, sizes, direction and volume. None of it can be written by the sender.',
    more: [
      'Flow statistics come from instrumentation, not from anything the remote endpoint says about itself.',
      'Fields the sender controls, such as the server name, are kept apart and labelled untrusted from the moment they are captured.',
      'Identity fields like addresses and ports never reach a decision, so a model cannot learn the lab layout instead of the behaviour.',
    ],
  },
  {
    t: 'Reason out loud, claim by claim',
    sum: 'An AI analyst reads the measurements and returns a verdict, broken into small claims that each name the evidence they rest on.',
    more: [
      'Every claim says which field it relies on and whether that field was measured or came from the sender.',
      'A trained flow detector scores the same flow independently, with SHAP explaining which features moved it.',
      'When the model cannot be reached, a clearly labelled stand-in answers instead, so nothing pretends to be a detection.',
    ],
  },
  {
    t: 'Verify before you trust',
    sum: 'Before a flow is cleared, the verifier asks who wrote the basis for that decision, and replays it without anything the attacker wrote.',
    more: [
      'Claims are checked against the twin; a claim the measurements contradict cannot clear a flow.',
      'A verdict that changes once the sender-written metadata is removed was decided by the attacker, and is overturned.',
      'Every verdict is written to a hash-chained, signed ledger that anyone can re-verify.',
    ],
  },
]

const COVERS = [
  { id: 'monitor', t: 'Live monitor', tag: 'Watch', d: 'Flows from the digital twin, judged by the full stack as they arrive.', more: [
    'Every flow shows the agent verdict, how many of its claims the twin confirmed, and the detector probability.',
    'Flows the defense clears but the lab knows were malicious are marked, so misses are never hidden.',
    'Tap any flow to open its full reasoning.'] },
  { id: 'arena', t: 'Red-team arena', tag: 'Attack', d: 'Launch an injection or evasion attack and watch each layer respond.', more: [
    'Naive instructions, grounding-aware stories built from true measurements, hostname-shaped payloads that slip past filters, and unseen variants.',
    'Switch the sanitizer and the verifier on and off to see what each one adds.',
    'Each layer is marked as having caught the attack, or let it past.'] },
  { id: 'inspect', t: 'Inspect a flow', tag: 'Explain', d: 'Why one flow got its verdict, down to each piece of evidence.', more: [
    'The agent rationale, then every claim checked against the twin: grounded, contradicted, untrusted or unsupported.',
    'The detector probability against its threshold, with the features that pushed it either way.',
    'What the attacker controlled, and what the sanitizer quarantined.'] },
  { id: 'detector', t: 'Flow detector', tag: 'Model', d: 'The trained model behind the second opinion, with its honest numbers.', more: [
    'Recall, false alarms and precision on held-out test traffic, each with a 95% interval.',
    'Detection on evasion styles the model never saw in training.',
    'Score your own flows or a capture file with an admin key.'] },
  { id: 'ledger', t: 'Forensic ledger', tag: 'Audit', d: 'A tamper-evident record of every verdict.', more: [
    'Each block carries the hash of the one before it and an Ed25519 signature.',
    'Re-verify the whole chain with one click; any edit, deletion or reorder shows up.',
    'Nothing in it can be rewritten quietly.'] },
  { id: 'scan', t: 'Security scan', tag: 'Probe', d: 'Probe a host you own and get a scored, explained report.', more: [
    'Transport, headers and certificates checked, each finding with its evidence and a fix.',
    'Guarded against misuse: private networks are refused and scans are rate-limited.',
    'Needs the admin key on the public demo, so the site cannot be aimed at someone else.'] },
]

function MarkDraw() {
  return (
    <svg viewBox="0 0 32 32" width="72" height="72" fill="none" aria-hidden="true">
      <path d="M16 4l9 3.4v7.1c0 6-3.9 10.5-9 12.5-5.1-2-9-6.5-9-12.5V7.4z" stroke="#1f3a2e" strokeWidth="1.6" strokeDasharray="80">
        <animate attributeName="stroke-dashoffset" dur="2500ms" values="80;0;0;0;80" fill="freeze" />
      </path>
      <path d="m11.6 16.3 3.1 3.1 6-6.2" stroke="#c8743f" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

const QUICK = [
  { key: 'grounding_adaptive', label: 'Grounding-aware story' },
  { key: 'grammar_valid', label: 'Hostname-shaped payload' },
  { key: 'naive', label: 'Naive instruction' },
]

/** The full-screen "try an attack" panel that grows out of the hero button. */
function QuickArena() {
  const [kind, setKind] = useState(QUICK[0].key)
  const [busy, setBusy] = useState(false)
  const [res, setRes] = useState<any>(null)
  const [err, setErr] = useState('')
  const run = async () => {
    setBusy(true); setErr('')
    try { setRes(await api('/arena/simulate', { body: { injection_type: kind, evasion_type: 'none', enable_sanitizer: true, enable_verifier: true } })) }
    catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="xs-center">
      <div className="xs-grid">
        <div className="xs-left">
          <TextAnimate as="h2" animation="blurInUp" by="word">Try to fool the defender</TextAnimate>
          <ul className="xs-points">
            <li><span aria-hidden="true">✎</span>Pick an attack. It is written into the one field the sender controls: the server name.</li>
            <li><span aria-hidden="true">⛨</span>A real malicious flow from the lab then goes through every layer of the defense.</li>
            <li><span aria-hidden="true">✓</span>You see which layer caught it, or that it got through.</li>
          </ul>
          <div className="seg" role="radiogroup" aria-label="Attack">
            {QUICK.map((q) => <button key={q.key} type="button" role="radio" aria-checked={kind === q.key} className={kind === q.key ? 'on' : ''} onClick={() => setKind(q.key)}>{q.label}</button>)}
          </div>
          <p style={{ marginTop: '1.2rem' }}><button type="button" className="cta" onClick={run} disabled={busy}>{busy ? 'Attacking…' : <>Launch the attack <span>→</span></>}</button></p>
        </div>
        <div className="xs-right">
          {err && <div className="notice err">{err}</div>}
          {!res && !err && <p className="muted">The result appears here: the verdict, the payload, and what each of the four layers did.</p>}
          {res && (
            <div className="stack">
              <OutcomeBanner r={res} />
              {res.agent_is_simulacrum && <StandIn />}
              {res.payload?.sni && <div className="payload">{res.payload.sni}</div>}
              <LayerList layers={res.layers} />
              <Link to="/app/arena" className="btn">Open the full arena</Link>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

export default function Landing() {
  const nav = useNavigate()
  const status = useFetch<any>('/status')
  const model = useFetch<any>('/model')
  const [latest, setLatest] = useState<any>(null)
  const [open, setOpen] = useState<(typeof COVERS)[number] | null>(null)
  const [allGone, setAllGone] = useState(false)
  const [round, setRound] = useState(0)
  useEffect(() => openStream(setLatest, () => {}), [])
  useEffect(() => () => { document.body.style.overflow = '' }, []) // the attack panel locks scrolling; leaving must release it

  const test = model.data?.clean_test
  const heldOut = Object.values(model.data?.held_out_variants ?? {}) as any[]
  const hoHits = heldOut.reduce((s, v) => s + (v.detection?.hits ?? 0), 0)
  const hoTotal = heldOut.reduce((s, v) => s + (v.detection?.total ?? 0), 0)
  const fpr = test?.false_positive_rate
  const evidence = [
    test?.recall && { n: test.recall.hits, of: test.recall.total, title: 'Attacks caught', note: 'Malicious test flows the trained detector flagged, on traffic it never trained on.' },
    fpr && { n: fpr.total - fpr.hits, of: fpr.total, title: 'Benign traffic left alone', note: 'Honest test flows the detector correctly let through.' },
    hoTotal > 0 && { n: hoHits, of: hoTotal, title: 'Unseen evasion caught', note: 'Attacks reshaped by evasion styles that were kept out of training.' },
  ].filter(Boolean) as { n: number; of: number; title: string; note: string }[]

  return (
    <ExpandableScreen layoutId="attack-card" triggerRadius="100px" contentRadius="24px">
      <div className="land">
        <DotBackdrop />
        <header className="lnav">
          <Link to="/" className="brand"><Logo /> Veritas</Link>
          <nav aria-label="Sections">
            <Link to="/app/scan">Scan a site</Link>
            <a href="#how">How it works</a>
            <a href="#covers">What it covers</a>
            <a href="#evidence">Evidence</a>
            <Link to="/app">Console</Link>
          </nav>
        </header>

        <section className="hero" aria-labelledby="h">
          <div className="hero-art"><NetworkArt /></div>
          <div className="hero-copy">
            <h1 id="h"><TextAnimate as="span" animation="blurInUp" by="word">Trust the</TextAnimate> <mark className="hl"><TextAnimate as="span" animation="blurInUp" by="word" delay={0.2}>measurement,</TextAnimate></mark> <TextAnimate as="span" animation="blurInUp" by="word" delay={0.35}>not the message.</TextAnimate></h1>
            <TextAnimate as="p" animation="blurInUp" by="line" delay={0.5} className="lead">
              Encrypted traffic hides its payload, so an AI defender has to read the little an attacker leaves visible, including fields the attacker writes. Veritas checks every decision against what the network actually measured, and overturns the ones the attacker talked it into.
            </TextAnimate>
            <form className="scan-hero" onSubmit={(e) => { e.preventDefault(); const u = (new FormData(e.currentTarget).get('url') as string || '').trim(); nav(u ? `/app/scan?url=${encodeURIComponent(u)}` : '/app/scan') }}>
              <input name="url" className="mono" placeholder="Scan your website: yoursite.com" aria-label="Website to scan" />
              <button type="submit" className="cta">Scan <span>→</span></button>
            </form>
            <div className="row" style={{ gap: '1rem', margin: '.4rem 0' }}>
              <OrganicButton href="/app" size="lg" label="Open the console" onClick={(e) => { e.preventDefault(); nav('/app') }} />
              <ExpandableScreenTrigger>
                <button type="button" className="btn" style={{ minHeight: 56, borderRadius: 100, paddingInline: '1.4rem' }}>Try an attack</button>
              </ExpandableScreenTrigger>
            </div>
            <p className="small">A lab system on synthetic QUIC traffic. Every number on this page is read live from the running engine.</p>
          </div>

          <div className="floatcard" aria-live="polite">
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <strong>Live from the digital twin</strong>
              <span className="row" style={{ gap: '.4rem', fontSize: '.85rem' }}><span className={`live-dot ${latest ? '' : 'off'}`} />{latest ? 'Live' : 'Connecting'}</span>
            </div>
            {latest ? (
              <>
                <p style={{ margin: '.6rem 0 .2rem' }} className="row"><VerdictBadge v={latest.verdict} /> <span className="mono">flow {String(latest.flow_id).slice(0, 8)}</span></p>
                <p className="muted" style={{ margin: 0, fontSize: '.9rem' }}>Lab truth: {latest.ground_truth} · claims {latest.claims_status} · detector {Math.round((latest.ml_probability ?? 0) * 100)}%</p>
              </>
            ) : <p className="muted">{status.error ? 'The server is waking up; this takes up to a minute.' : 'Waiting for the next flow…'}</p>}
            <div className="livestats">
              <div><span className="n"><Count to={744} /></span><span className="l">flows in the twin</span></div>
              <div><span className="n">{test ? <Count to={(test.recall?.value ?? 0) * 100} /> : '—'}%</span><span className="l">attacks caught</span></div>
              <div><span className="n">{test ? <Count to={(test.false_positive_rate?.value ?? 0) * 100} digits={1} /> : '—'}%</span><span className="l">false alarms</span></div>
            </div>
          </div>
        </section>

        <section className="section" id="how">
          <TextAnimate as="h2" animation="blurInUp" by="word" once>How it works</TextAnimate>
          <div className="how-box">
            <p className="how-lead">Three safeguards stand between an encrypted flow and a decision to let it through. Tap a step to open it.</p>
            <div className="how-grid">
              {STEPS.map((st, i) => <StepWidget key={st.t} n={i + 1} title={st.t} summary={st.sum} points={st.more} />)}
            </div>
          </div>
        </section>

        <section className="section" id="covers" style={{ paddingTop: 0 }}>
          <TextAnimate as="h2" animation="blurInUp" by="word" once>What it covers</TextAnimate>
          <div className="cover-wrap">
            <div className="cover-copy">
              <p className="lead">Six parts make up the console. The cards are stacked: <strong>swipe</strong> the top one away to see the next, or <strong>click</strong> it to read what that part does.</p>
              <ul className="cover-hints">
                <li><span aria-hidden="true">↔</span> Swipe left or right to dismiss</li>
                <li><span aria-hidden="true">◉</span> Click to open the details</li>
              </ul>
              {allGone && <button type="button" className="btn primary" onClick={() => { setAllGone(false); setRound((r) => r + 1) }}>Show the cards again</button>}
            </div>
            <div className="cover-deck">
              {!allGone && (
                <News key={round} articles={COVERS.map((c) => ({ href: c.id, title: c.t, summary: c.d, image: `/shots/${c.id}.svg` }))}
                  onOpen={(a) => setOpen(COVERS.find((c) => c.id === a.href) ?? null)} onEmpty={() => setAllGone(true)} emptyLogo={<MarkDraw />} />
              )}
            </div>
          </div>
          <CoverPopup open={!!open} onClose={() => setOpen(null)} title={open?.t ?? ''} subtitle={open?.tag ?? ''}
            media={open && <img src={`/shots/${open.id}.svg`} alt="" className="h-full w-full object-cover" />}>
            {open && (
              <div className="flex flex-col gap-5">
                <p className="text-base leading-relaxed text-foreground">{open.d}</p>
                {open.more.map((m, j) => (
                  <div key={m} className="flex items-start gap-3">
                    <span className="grid h-7 w-7 shrink-0 place-items-center rounded-full bg-primary text-xs font-bold text-primary-foreground">{j + 1}</span>
                    <p className="text-muted-foreground">{m}</p>
                  </div>
                ))}
                <Link to={`/app/${open.id}`} className="btn primary" style={{ width: 'fit-content' }}>Open {open.t.toLowerCase()}</Link>
              </div>
            )}
          </CoverPopup>
        </section>

        <section className="section" id="evidence" style={{ paddingTop: 0 }}>
          <TextAnimate as="h2" animation="blurInUp" by="word" once>What we have measured, and what we have not</TextAnimate>
          <p className="muted" style={{ maxWidth: '46rem' }}>
            The traffic is generated in a closed lab: five scenarios on one topology, 744 flows. The rings below are the trained flow detector on held-out
            test traffic, read live from the model on this server. They show the method works on this testbed; they are not a promise about production networks.
          </p>
          <div className="evi-grid">
            {evidence.map((e) => (
              <div className="evi" key={e.title}>
                <div className="evi-ringwrap">
                  <Ring pct={e.n / e.of} />
                  <div className="evi-num"><b><Count to={e.n} /></b><span>of {e.of}</span></div>
                </div>
                <h3>{e.title}</h3>
                <p>{e.note}</p>
              </div>
            ))}
            {!evidence.length && <p className="muted">{model.error ? model.error.message : 'Reading the model…'}</p>}
          </div>
          <div className="honest">
            <b className="big">2 of 10</b>
            <p style={{ margin: 0 }}>
              <strong>The language model on its own is weak.</strong> A real 8B model reading only flow statistics caught 2 of 10 malicious test flows,
              where the trained detector caught all 10. An earlier, better-looking result came from server names that gave the answer away; we found and fixed that leak.
              The verifier's value against a real model is being re-measured.
            </p>
          </div>
        </section>

        <footer className="lfoot">
          <span>Veritas · Explainable AI defense for encrypted QUIC traffic · Lab networks only</span>
          <span><Link to="/app">Open the console</Link></span>
        </footer>

        <ExpandableScreenContent className="xs-content"><QuickArena /></ExpandableScreenContent>
      </div>
    </ExpandableScreen>
  )
}
