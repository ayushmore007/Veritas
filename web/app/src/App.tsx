import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import { Link, Navigate, Outlet, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { openStream } from './api'
import { CommandSearch, type CommandItem } from './components/CommandSearch'
import { DotBackdrop } from './components/DotBackdrop'
import { TreeMenu, type MenuItem } from './components/TreeMenu'
import { Logo, verdictLabel } from './components/ui'
import Landing from './pages/Landing'

// The console loads on demand, so the landing page does not carry every screen.
const Overview = lazy(() => import('./pages/Overview'))
const Monitor = lazy(() => import('./pages/Monitor'))
const Arena = lazy(() => import('./pages/Arena'))
const Inspect = lazy(() => import('./pages/Inspect'))
const Detector = lazy(() => import('./pages/Detector'))
const Ledger = lazy(() => import('./pages/Ledger'))
const Scan = lazy(() => import('./pages/Scan'))
const Owner = lazy(() => import('./pages/Owner'))
const Settings = lazy(() => import('./pages/Settings'))

const MENU: MenuItem[] = [
  { id: 'scan', label: 'Scan a website', icon: '⌖', to: '/app/scan' },
  { id: 'owner', label: 'Owner check', icon: '⚿', to: '/app/owner' },
  { id: 'overview', label: 'Overview', icon: '▦', to: '/app' },
  { id: 'defense', label: 'Defense', icon: '⛨', children: [
    { id: 'monitor', label: 'Live monitor', icon: '◉', to: '/app/monitor' },
    { id: 'arena', label: 'Red-team arena', icon: '⚔', to: '/app/arena' },
    { id: 'inspect', label: 'Inspect a flow', icon: '⌕', to: '/app/inspect' },
  ] },
  { id: 'models', label: 'Detector', icon: '◈', to: '/app/detector' },
  { id: 'ledger', label: 'Forensic ledger', icon: '⛓', to: '/app/ledger' },
  { id: 'settings', label: 'Settings', icon: '⚙', to: '/app/settings' },
]

const flat = (items: MenuItem[]): MenuItem[] => items.flatMap((i) => (i.children ? flat(i.children) : [i]))
const activeLeaf = (path: string): string | null => {
  const leaves = flat(MENU).filter((l) => l.to && (l.to === '/app' ? path === '/app' : path.startsWith(l.to)))
  leaves.sort((a, b) => (b.to?.length ?? 0) - (a.to?.length ?? 0))
  return leaves[0]?.id ?? null
}

/** The latest live verdicts, scrolling along the top bar like a newsroom ticker. */
function LiveTicker() {
  const [items, setItems] = useState<any[]>([])
  useEffect(() => openStream((e) => setItems((xs) => [e, ...xs].slice(0, 8)), () => {}), [])
  if (!items.length) return <div className="ticker" aria-hidden="true"><span className="ticker-tag"><span className="ticker-dot" />Live</span><div className="ticker-view"><span className="ticker-item">Connecting to the digital twin…</span></div></div>
  const row = items.map((e) => (
    <span className="ticker-item" key={e.event_id}>
      <b>{verdictLabel(e.verdict)}</b> flow {String(e.flow_id).slice(0, 8)} · truth {e.ground_truth} · claims {e.claims_status}
    </span>
  ))
  return (
    <div className="ticker" role="status" aria-label="Latest live verdicts">
      <span className="ticker-tag"><span className="ticker-dot" />Live</span>
      <div className="ticker-view"><div className="ticker-track">{row}{row}</div></div>
    </div>
  )
}

function Shell() {
  const nav = useNavigate()
  const loc = useLocation()
  const [open, setOpen] = useState(false)
  const [mini, setMini] = useState(() => { try { return localStorage.getItem('side-mini') === '1' } catch { return false } })
  const toggleMini = (v: boolean) => { setMini(v); try { localStorage.setItem('side-mini', v ? '1' : '0') } catch { /* private window */ } }
  useEffect(() => setOpen(false), [loc.pathname])
  const commands = useMemo<CommandItem[]>(() => [
    ...flat(MENU).map((l) => ({ id: l.id, title: l.label, section: 'Pages', icon: l.icon, action: () => nav(l.to!) })),
    { id: 'x-random', title: 'Inspect a random flow', section: 'Actions', icon: '⤮', action: () => nav('/app/inspect?random=1') },
    { id: 'x-home', title: 'Landing page', section: 'Help', icon: '⌂', action: () => nav('/') },
  ], [nav])
  const inspectFlow = (q: string): CommandItem[] => [
    { id: 'q-flow', title: `Inspect flow “${q}”`, section: 'Search', icon: '⌕', action: () => nav(`/app/inspect?flow=${encodeURIComponent(q)}`) },
  ]
  return (
    <div className={`shell ${mini ? 'mini' : ''}`}>
      <DotBackdrop />
      <a className="skip" href="#main">Skip to content</a>
      <aside className={`side ${open ? 'open' : ''}`} aria-label="Primary">
        <div className="side-head">
          <button type="button" className="side-toggle" onClick={() => toggleMini(!mini)} aria-label={mini ? 'Expand the menu' : 'Collapse the menu'} aria-pressed={mini} title={mini ? 'Expand' : 'Collapse'}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="3" /><path d="M9 4v16" /><path className="chev" d="m15 9-3 3 3 3" /></svg>
          </button>
        </div>
        <Link to="/" className="profile" style={{ textDecoration: 'none' }}>
          <Logo size={40} />
          <div className="who">
            <strong>Veritas</strong>
            <span>Explainable traffic defense</span>
          </div>
        </Link>
        <nav aria-label="Pages">
          <TreeMenu menuData={MENU} activeId={activeLeaf(loc.pathname)} onSelect={(i) => i.to && nav(i.to)} onGroupOpen={() => mini && toggleMini(false)} />
        </nav>
      </aside>
      <div className="main">
        <header className="top">
          <button className="btn sm menu-btn" onClick={() => setOpen(!open)} aria-label="Toggle menu">☰</button>
          <CommandSearch items={commands} extra={inspectFlow} />
          <LiveTicker />
        </header>
        <main id="main" className="content page-in" key={loc.pathname}><Suspense fallback={<p className="muted" role="status">Loading…</p>}><Outlet /></Suspense></main>
      </div>
    </div>
  )
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/app" element={<Shell />}>
        <Route index element={<Overview />} />
        <Route path="monitor" element={<Monitor />} />
        <Route path="arena" element={<Arena />} />
        <Route path="inspect" element={<Inspect />} />
        <Route path="detector" element={<Detector />} />
        <Route path="ledger" element={<Ledger />} />
        <Route path="scan" element={<Scan />} />
        <Route path="owner" element={<Owner />} />
        <Route path="settings" element={<Settings />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
