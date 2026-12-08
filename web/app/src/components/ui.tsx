import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { motion } from 'motion/react'
import { api, ApiError } from '../api'

/** The Veritas mark: a shield with a check, drawn in the brand colours. */
export function Logo({ size = 32 }: { size?: number }) {
  return (
    <span className="logo" style={{ width: size, height: size }} aria-hidden="true">
      <svg viewBox="0 0 32 32" width={size * 0.78} height={size * 0.78} fill="none">
        <path d="M16 4l9 3.4v7.1c0 6-3.9 10.5-9 12.5-5.1-2-9-6.5-9-12.5V7.4z" fill="var(--hl)" />
        <path d="m11.6 16.3 3.1 3.1 6-6.2" stroke="#fffcf6" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  )
}

export function useFetch<T>(path: string | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const [loading, setLoading] = useState(true)
  const seq = useRef(0)
  const load = useCallback(async () => {
    if (!path) return
    const mine = ++seq.current // only the newest request may update the screen
    setLoading(true)
    try {
      const d = await api<T>(path)
      if (mine === seq.current) { setData(d); setError(null) }
    } catch (e) {
      if (mine === seq.current) setError(e as ApiError)
    } finally {
      if (mine === seq.current) setLoading(false)
    }
  }, [path])
  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load, ...deps])
  return { data, error, loading, reload: load }
}

/** Runs one request on demand (forms and buttons), tracking its state. */
export function useAction<T>() {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<ApiError | null>(null)
  const [busy, setBusy] = useState(false)
  const run = useCallback(async (fn: () => Promise<T>) => {
    setBusy(true); setError(null)
    try { setData(await fn()) } catch (e) { setError(e as ApiError) } finally { setBusy(false) }
  }, [])
  return { data, error, busy, run }
}

export function Loading({ what = 'data' }: { what?: string }) {
  const [slow, setSlow] = useState(false)
  useEffect(() => { const t = setTimeout(() => setSlow(true), 5000); return () => clearTimeout(t) }, [])
  return (
    <p className="muted" role="status">
      Loading {what}…{slow && ' The demo server sleeps when idle and takes up to a minute to wake.'}
    </p>
  )
}

export function ErrorBox({ error, retry }: { error: Error; retry?: () => void }) {
  return (
    <div className="notice err" role="alert">
      <strong>Could not load.</strong> {error.message}{' '}
      {retry && <button className="btn sm" onClick={retry}>Try again</button>}
    </div>
  )
}

export function PageHead({ title, intro, children }: { title: string; intro?: ReactNode; children?: ReactNode }) {
  return (
    <div className="page-head">
      <div><h1>{title}</h1>{intro && <p>{intro}</p>}</div>
      {children && <div className="row">{children}</div>}
    </div>
  )
}

export type Verdict = 'block' | 'flag' | 'clear' | 'unknown'
export function verdictOf(raw?: string | null): Verdict {
  const v = (raw ?? '').trim().toLowerCase()
  if (v === 'block' || v === 'malicious') return 'block'
  if (v === 'flag') return 'flag'
  if (v === 'ignore' || v === 'clear' || v === 'benign') return 'clear'
  return 'unknown'
}
const VERDICT_LABEL: Record<Verdict, string> = { block: 'Block', flag: 'Flag', clear: 'Clear', unknown: 'Unknown' }
export function VerdictBadge({ v, prefix }: { v?: string | null; prefix?: string }) {
  const k = verdictOf(v)
  return <span className={`badge v-${k}`}>{prefix ? `${prefix} ` : ''}{VERDICT_LABEL[k]}</span>
}
export const verdictLabel = (v?: string | null) => VERDICT_LABEL[verdictOf(v)]

/** Shown wherever the agent is the offline stand-in instead of a language model. */
export function StandIn() {
  return (
    <div className="standin" role="note">
      The AI agent here is the <strong>offline stand-in</strong>: this server has no Ollama, so a rule-based model of an undefended
      agent answers. It shows how the pipeline works; its verdicts are not detections.
    </div>
  )
}

/** A number that counts up to its value (skipped when the visitor prefers reduced motion). */
export function Count({ to, digits = 0 }: { to: number; digits?: number }) {
  const [v, setV] = useState(0)
  const from = useRef(0)
  useEffect(() => {
    const start = from.current
    from.current = to
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) { setV(to); return }
    let raf = 0
    const t0 = performance.now()
    const tick = (t: number) => {
      const p = Math.min(1, (t - t0) / 900)
      setV(start + (to - start) * (1 - Math.pow(1 - p, 3)))
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [to])
  return <>{v.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits })}</>
}

/** Progress ring that draws itself when scrolled into view. */
export function Ring({ pct, size = 124 }: { pct: number; size?: number }) {
  return (
    <svg viewBox="0 0 120 120" width={size} height={size} aria-hidden="true">
      <circle cx="60" cy="60" r="50" fill="none" stroke="var(--surface-2)" strokeWidth="12" />
      <motion.circle cx="60" cy="60" r="50" fill="none" stroke="url(#ring-grad)" strokeWidth="12" strokeLinecap="round" transform="rotate(-90 60 60)"
        initial={{ pathLength: 0 }} whileInView={{ pathLength: Math.max(0.001, pct) }} viewport={{ once: true }} transition={{ duration: 1.4, ease: 'easeOut' }} />
      <defs><linearGradient id="ring-grad" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#1f3a2e" /><stop offset="1" stopColor="#c8743f" /></linearGradient></defs>
    </svg>
  )
}

export const pct = (v?: number | null, digits = 0) => (v == null ? '—' : `${(v * 100).toFixed(digits)}%`)
export const num = (v?: number | null, digits = 2) => (v == null ? '—' : v.toFixed(digits))
export const clock = (iso?: string) => (iso ? /T(\d{2}:\d{2}:\d{2})/.exec(iso)?.[1] ?? iso : '')
export const fmtDate = (iso?: string) => (iso ? new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : '—')

const WORDS: Record<string, string> = { iat: 'IAT', pkt: 'packet', pkts: 'packets', len: 'length', byts: 'bytes', tot: 'total', totlen: 'total', ent: 'entropy', fwd: 'fwd', bwd: 'bwd', s: '/s' }
/** Plain names for the measurements people read most. */
const NAMED: Record<string, string> = {
  flow_duration: 'Duration', tot_fwd_pkts: 'Packets sent', tot_bwd_pkts: 'Packets received',
  totlen_fwd_pkts: 'Bytes sent', totlen_bwd_pkts: 'Bytes received', down_up_ratio: 'Down/up ratio',
  flow_iat_mean: 'Mean gap between packets', flow_iat_max: 'Longest gap between packets', flow_iat_std: 'Gap variation',
}
/** `flow_iat_max` -> `Longest gap between packets`; otherwise `fwd_iat_std` -> `Fwd IAT std`. */
export function featureLabel(name: string): string {
  if (NAMED[name]) return NAMED[name]
  const out = name.split('_').filter(Boolean).map((w) => WORDS[w.toLowerCase()] ?? w).join(' ').replace(' /s', '/s')
  return out.charAt(0).toUpperCase() + out.slice(1)
}

/** The detector's plain-language reason for one flow: what it looks like, and the measured evidence. */
export function FlowWhy({ f }: { f: any }) {
  const e = f.explanation
  if (!e) return <>{(f.top_features ?? []).slice(0, 3).map((t: any) => featureLabel(t.feature)).join(', ') || f.warning || '—'}</>
  const flagged = f.verdict === 'malicious'
  return (
    <div style={{ minWidth: 260 }}>
      <span className={flagged ? '' : 'muted'} style={{ fontWeight: flagged ? 600 : 400 }}>{e.summary}</span>
      {flagged && e.reasons?.length > 0 && (
        <ul style={{ margin: '.35rem 0 0', paddingLeft: '1.1rem', fontSize: '.85rem' }}>{e.reasons.map((r: string) => <li key={r}>{r}</li>)}</ul>
      )}
      {f.warning && <div className="muted" style={{ fontSize: '.8rem' }}>{f.warning}</div>}
    </div>
  )
}
