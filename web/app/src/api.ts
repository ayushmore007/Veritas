// Thin client for veritas-api (src/veritas/api). Same origin, so no CORS and no hard-coded host.
// The admin key, when the visitor has one, lives in localStorage and goes out as X-API-Key.

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

const KEY = 'veritas_key'
export const getKey = (): string => { try { return localStorage.getItem(KEY) ?? '' } catch { return '' } }
export const setKey = (k: string) => { try { if (k) localStorage.setItem(KEY, k); else localStorage.removeItem(KEY) } catch { /* private window */ } }

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; form?: FormData } = {}): Promise<T> {
  // Marks requests from this build; the server clears browser storage for stale dashboards (CURRENT_UI in app.py).
  const headers: Record<string, string> = { 'X-Veritas-UI': '3' }
  const key = getKey()
  if (key) headers['X-API-Key'] = key
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  let r: Response
  try {
    r = await fetch(`/api${path}`, {
      method: opts.method ?? (opts.body !== undefined || opts.form ? 'POST' : 'GET'),
      headers,
      body: opts.form ?? (opts.body !== undefined ? JSON.stringify(opts.body) : undefined),
    })
  } catch {
    throw new ApiError(0, 'Could not reach the Veritas server. Check your connection; a sleeping server takes up to a minute to wake.')
  }
  const text = await r.text()
  let j: any = null
  try { j = text ? JSON.parse(text) : null } catch { /* not JSON */ }
  if (!r.ok || (j && j.success === false)) {
    const detail = typeof j?.detail === 'string' ? j.detail : j?.error
    if (r.status === 401 || r.status === 403) {
      throw new ApiError(r.status, 'This needs the admin key. Add it under Settings; reading and simulating never do.')
    }
    throw new ApiError(r.status, detail || `Server error (HTTP ${r.status}).`)
  }
  return j as T
}

/** Server-sent events from the live monitor. EventSource cannot send headers, so the key goes in the query. */
export function openStream(onAlert: (e: any) => void, onState: (live: boolean) => void): () => void {
  const key = getKey()
  const es = new EventSource(`/api/monitor/stream${key ? `?token=${encodeURIComponent(key)}` : ''}`)
  es.addEventListener('connected', () => onState(true))
  es.addEventListener('alert', (ev) => { try { onAlert(JSON.parse((ev as MessageEvent).data)) } catch { /* skip a malformed event */ } })
  es.onerror = () => onState(false)
  return () => es.close()
}
