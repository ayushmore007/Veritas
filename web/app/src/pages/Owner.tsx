import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api } from '../api'
import { ErrorBox, featureLabel, num, useAction, VerdictBadge } from '../components/ui'

const SEV: Record<string, string> = { critical: 'b-danger', high: 'b-danger', medium: 'b-warn', low: 'b-neutral' }

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return <button type="button" className="btn sm" onClick={() => { try { navigator.clipboard.writeText(text) } catch { /* blocked */ } setDone(true); setTimeout(() => setDone(false), 1500) }}>{done ? '✓ Copied' : 'Copy'}</button>
}

function CodeLine({ text }: { text: string }) {
  return <div className="fix-code"><pre>{text}</pre><Copy text={text} /></div>
}

/** How to put the verification file on the site, per host, for someone who has never done it. */
const FILE_STEPS: Record<string, (token: string) => { text: string; code?: string }[]> = {
  'FastAPI (Python)': (t) => [
    { text: 'Open your project in VS Code and find the file with `app = FastAPI(`.' },
    { text: 'Paste this block below that line. It serves the verification file:', code: `from fastapi.responses import PlainTextResponse\n\n@app.get("/.well-known/veritas-verify.txt", include_in_schema=False)\ndef veritas_verify():\n    return PlainTextResponse("${t}")` },
    { text: 'Save, then send it to your host:', code: 'git add .\ngit commit -m "Veritas ownership check"\ngit push' },
    { text: 'Wait until your host shows the new version as live (about 2 minutes on Render), then press Verify below.' },
  ],
  'Static site (Netlify, Vercel, Render static, GitHub Pages)': (t) => [
    { text: 'Open your project in VS Code. Find the folder whose files are published as-is: `public` for React/Vite/Next, otherwise the top folder.' },
    { text: 'Inside it, create a folder named exactly `.well-known` (with the dot).' },
    { text: 'Inside `.well-known`, create a file named exactly `veritas-verify.txt`.' },
    { text: 'Paste this text into the file, nothing else:', code: t },
    { text: 'Save, then send it to your host:', code: 'git add .\ngit commit -m "Veritas ownership check"\ngit push' },
    { text: 'Wait for the new deploy to finish, then press Verify below.' },
  ],
  'Express (Node.js)': (t) => [
    { text: 'Open the file with `const app = express()` and paste this right after it:', code: `app.get('/.well-known/veritas-verify.txt', (req, res) => res.type('text').send('${t}'));` },
    { text: 'Save, then send it to your host:', code: 'git add .\ngit commit -m "Veritas ownership check"\ngit push' },
    { text: 'Wait for the new deploy to finish, then press Verify below.' },
  ],
  'Own server (Nginx, Apache)': (t) => [
    { text: 'Connect to your server, then create the folder and the file in your website root (often /var/www/html):', code: `sudo mkdir -p /var/www/html/.well-known\necho "${t}" | sudo tee /var/www/html/.well-known/veritas-verify.txt` },
    { text: 'Open the address shown above in your browser; you should see the code. Then press Verify below.' },
  ],
  'DNS record (any host, no code)': (t) => [
    { text: 'Sign in where you bought your domain (GoDaddy, Namecheap, Cloudflare, Hostinger…) and open its DNS settings.' },
    { text: 'Add a new record. Type: TXT. Name / Host: @ (or leave empty). Value:', code: `veritas-verify=${t}` },
    { text: 'Save. DNS changes can take 5 to 30 minutes to appear, then press Verify below.' },
  ],
}

const CAPTURE_STEPS = [
  'Install Wireshark (free) from wireshark.org on the computer that runs your site, or on any computer while you use the site.',
  'Open Wireshark and double-click your network connection (Wi-Fi or Ethernet). Capturing starts.',
  'Use your website for a minute (open pages, log in, submit a form).',
  'Click the red square to stop, then File → Save As, and save as .pcapng.',
  'Upload that file below.',
]
const LOG_STEPS = [
  'Own server (Nginx): the log is /var/log/nginx/access.log. Download it with: scp user@your-server:/var/log/nginx/access.log .',
  'Own server (Apache): the log is /var/log/apache2/access.log.',
  'Render: open your service → Logs → download, or copy the request lines into a .log file.',
  'cPanel hosting: Metrics → Raw Access → download the file for your domain and unzip it.',
  'Upload that file below.',
]

export default function Owner() {
  const [params] = useSearchParams()
  const [host, setHost] = useState(params.get('site') ?? '')
  const [platform, setPlatform] = useState(Object.keys(FILE_STEPS)[0])
  const [token, setToken] = useState(() => { try { return sessionStorage.getItem('veritas_site_token') ?? '' } catch { return '' } })
  const [verifiedHost, setVerifiedHost] = useState(() => { try { return sessionStorage.getItem('veritas_site_host') ?? '' } catch { return '' } })
  const [howTo, setHowTo] = useState<'capture' | 'log'>('capture')
  const challenge = useAction<any>()
  const verify = useAction<any>()
  const analyze = useAction<any>()
  const ch = challenge.data
  const isVerified = !!token && verifiedHost && (!ch || ch.host === verifiedHost)

  const doVerify = () => verify.run(async () => {
    const v = await api('/owner/verify', { body: { host: ch.host } })
    if (v.verified) {
      setToken(v.site_token); setVerifiedHost(v.host)
      try { sessionStorage.setItem('veritas_site_token', v.site_token); sessionStorage.setItem('veritas_site_host', v.host) } catch { /* private window */ }
    }
    return v
  })
  const upload = (f: File) => {
    const form = new FormData()
    form.append('host', verifiedHost); form.append('site_token', token); form.append('file', f)
    analyze.run(() => api('/owner/analyze', { form }))
  }
  const a = analyze.data

  return (
    <>
      <div className="page-head"><div><h1>Owner check</h1><p>Prove you own a website, then let Veritas look inside its traffic for attacks. Three steps.</p></div></div>
      <div className="stack">
        <div className={`card wizard ${ch ? 'done' : 'active'}`}>
          <h2><span className="wiz-n">1</span> Which website is yours?</h2>
          <form className="row" onSubmit={(e) => { e.preventDefault(); if (host.trim()) challenge.run(() => api('/owner/challenge', { body: { host: host.trim() } })) }}>
            <input className="mono" style={{ flex: '1 1 260px', width: 'auto' }} value={host} onChange={(e) => setHost(e.target.value)} placeholder="yoursite.com" />
            <button type="submit" className="btn primary" disabled={!host.trim() || challenge.busy}>{challenge.busy ? 'Working…' : 'Get my code'}</button>
          </form>
          {challenge.error && <div style={{ marginTop: '.8rem' }}><ErrorBox error={challenge.error} /></div>}
        </div>

        {ch && (
          <div className={`card wizard ${verify.data?.verified ? 'done' : 'active'}`}>
            <h2><span className="wiz-n">2</span> Put this code on {ch.host}</h2>
            <p className="muted" style={{ marginTop: 0 }}>This proves the site is yours. Pick how your site is built and follow the steps. When done, this address must show the code: <a href={ch.file_url} target="_blank" rel="noreferrer" className="mono">{ch.file_url}</a></p>
            <CodeLine text={ch.token} />
            <div className="seg" style={{ margin: '.9rem 0' }}>{Object.keys(FILE_STEPS).map((n) => <button key={n} type="button" className={platform === n ? 'on' : ''} onClick={() => setPlatform(n)}>{n}</button>)}</div>
            <ol className="fix-steps">
              {FILE_STEPS[platform](ch.token).map((s, i) => (
                <li key={`${platform}-${i}`}><span className="fix-n">{i + 1}</span><div style={{ minWidth: 0 }}><p style={{ margin: 0 }}>{s.text}</p>{s.code && <CodeLine text={s.code} />}</div></li>
              ))}
            </ol>
            <div className="row" style={{ marginTop: '1rem' }}>
              <button type="button" className="cta" style={{ margin: 0 }} onClick={doVerify} disabled={verify.busy}>{verify.busy ? 'Checking…' : <>Verify <span>→</span></>}</button>
            </div>
            {verify.error && <div style={{ marginTop: '.8rem' }}><ErrorBox error={verify.error} /></div>}
            {verify.data && (verify.data.verified
              ? <div className="notice ok" style={{ marginTop: '.8rem' }}><strong>Verified.</strong> You own {verify.data.host} ({verify.data.method === 'dns' ? 'DNS record' : 'file'} found). Step 3 is unlocked.</div>
              : <div className="notice warn" style={{ marginTop: '.8rem' }}><strong>Not found yet.</strong> {verify.data.message}</div>)}
          </div>
        )}

        {isVerified && (
          <div className="card wizard active">
            <h2><span className="wiz-n">3</span> Upload traffic from {verifiedHost}</h2>
            <p className="muted" style={{ marginTop: 0 }}>Upload either a <strong>packet capture</strong> (.pcap / .pcapng) or your web server's <strong>access log</strong> (.log). Veritas finds the attacks in it and explains each one.</p>
            <div className="seg" style={{ marginBottom: '.7rem' }}>
              <button type="button" className={howTo === 'capture' ? 'on' : ''} onClick={() => setHowTo('capture')}>How to get a capture</button>
              <button type="button" className={howTo === 'log' ? 'on' : ''} onClick={() => setHowTo('log')}>How to get an access log</button>
            </div>
            <ol className="fix-steps">{(howTo === 'capture' ? CAPTURE_STEPS : LOG_STEPS).map((s, i) => <li key={s}><span className="fix-n">{i + 1}</span><p style={{ margin: 0 }}>{s}</p></li>)}</ol>
            <label className="cta" style={{ marginTop: '1rem', cursor: 'pointer' }}>⇪ Choose a file to analyse
              <input type="file" accept=".pcap,.pcapng,.log,.txt" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) upload(f); e.target.value = '' }} />
            </label>
            <p className="muted" style={{ fontSize: '.85rem' }}>No file of your own? Test files are in the Veritas folder: <span className="mono">samples/FOR-TESTING-traffic.pcapng</span> and <span className="mono">samples/FOR-TESTING-access.log</span>.</p>
          </div>
        )}

        {analyze.busy && <div className="card muted">Analysing… captures take up to a minute.</div>}
        {analyze.error && <ErrorBox error={analyze.error} />}
        {a && !analyze.busy && (a.kind === 'capture' ? <CaptureResult a={a} /> : <LogResult a={a} />)}
      </div>
    </>
  )
}

function CaptureResult({ a }: { a: any }) {
  const flows: any[] = a.flows ?? []
  const bad = flows.filter((f) => f.verdict === 'malicious')
  return (
    <div className="stack">
      <div className={`outcome ${bad.length ? 'lost' : 'won'}`}>
        <span style={{ fontSize: '2rem' }} aria-hidden="true">{bad.length ? '⚠' : '⛨'}</span>
        <div style={{ flex: 1 }}><strong>{bad.length ? `${bad.length} suspicious connection${bad.length > 1 ? 's' : ''}` : 'No attacks found'}</strong><span>{flows.length} connections checked by the trained traffic detector.</span></div>
      </div>
      <div className="tablewrap">
        <table>
          <thead><tr><th>Connection</th><th>Verdict</th><th className="num">Risk</th><th>Why (main signals)</th></tr></thead>
          <tbody>{flows.map((f, i) => (
            <tr key={f.flow_id ?? i}>
              <td className="mono">{f.src_ip}:{f.src_port} → {f.dst_ip}:{f.dst_port}<div className="muted" style={{ fontSize: '.8rem' }}>{f.packets} packets · {num(f.duration_s)} s</div></td>
              <td><VerdictBadge v={f.verdict} /></td>
              <td className="num">{Math.round((f.malicious_probability ?? 0) * 100)}%</td>
              <td>{(f.top_features ?? []).slice(0, 3).map((t: any) => featureLabel(t.feature)).join(', ') || '—'}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      <p className="muted" style={{ fontSize: '.85rem', margin: 0 }}>The detector was trained on lab traffic; on other networks treat its verdicts as leads to investigate, not proof.</p>
    </div>
  )
}

function LogResult({ a }: { a: any }) {
  const findings: any[] = a.findings ?? []
  return (
    <div className="stack">
      <div className={`outcome ${findings.length ? 'lost' : 'won'}`}>
        <span style={{ fontSize: '2rem' }} aria-hidden="true">{findings.length ? '⚠' : '⛨'}</span>
        <div style={{ flex: 1 }}><strong>{findings.length ? `${a.findings_total} attack${a.findings_total > 1 ? 's' : ''} found` : 'No attacks found'}</strong><span>{a.requests} requests checked · {a.clean_requests} looked normal.</span></div>
      </div>
      {findings.length > 0 && (
        <div className="cols">
          <div className="card">
            <h2>What kind of attacks</h2>
            {Object.entries(a.by_category as Record<string, number>).map(([k, v]) => <div className="bar" key={k}><span style={{ fontSize: '.85rem' }}>{k}</span><i style={{ width: `${(v / Math.max(...Object.values(a.by_category as Record<string, number>))) * 100}%` }} /><span>{v}</span></div>)}
          </div>
          <div className="card">
            <h2>Who is attacking</h2>
            <p className="muted" style={{ marginTop: 0, fontSize: '.88rem' }}>Block these addresses in your firewall or host's settings.</p>
            {(a.top_attackers ?? []).map((t: any) => <div key={t.ip} className="row" style={{ justifyContent: 'space-between', padding: '.3rem 0' }}><span className="mono">{t.ip}</span><span className="muted">{t.findings} attacks · {t.requests} requests</span></div>)}
          </div>
        </div>
      )}
      {findings.length > 0 && (
        <div className="tablewrap">
          <table>
            <thead><tr><th>Severity</th><th>Attack</th><th>From</th><th>Request</th><th>What it means</th></tr></thead>
            <tbody>{findings.map((f, i) => (
              <tr key={i}>
                <td><span className={`badge ${SEV[f.severity] ?? 'b-neutral'}`}>{f.severity}</span></td>
                <td>{f.category}{f.blocked && <div className="ok-text" style={{ fontSize: '.8rem' }}>blocked by your site</div>}</td>
                <td className="mono">{f.ip}</td>
                <td className="mono" style={{ maxWidth: 280 }}>{f.request}{f.line && <div className="muted" style={{ fontSize: '.78rem' }}>line {f.line}</div>}</td>
                <td>{f.why}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </div>
  )
}
