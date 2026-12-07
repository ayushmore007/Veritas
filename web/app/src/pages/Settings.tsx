import { useState } from 'react'
import { api, getKey, setKey } from '../api'
import { ErrorBox, PageHead, useAction, useFetch } from '../components/ui'

export default function Settings() {
  const [key, setKeyInput] = useState(getKey())
  const [show, setShow] = useState(false)
  const check = useAction<any>()
  const hook = useFetch<any>(getKey() ? '/webhooks/config' : null)
  const [url, setUrl] = useState('')
  const saveHook = useAction<any>()
  const testHook = useAction<any>()
  return (
    <>
      <PageHead title="Settings" intro="Everything on this site works without signing in, including website scans and the owner check. The admin key only unlocks the Detector's upload box and webhooks." />
      <div className="cols">
        <form className="card" onSubmit={(e) => { e.preventDefault(); setKey(key.trim()); check.run(() => api('/webhooks/config')) }}>
          <h2>Admin key</h2>
          <p className="muted" style={{ marginTop: 0, fontSize: '.92rem' }}>On Render it is the <span className="mono">VERITAS_API_KEY</span> value under the service's Environment tab. It stays in this browser.</p>
          <div className="pwrow" style={{ position: 'relative' }}>
            <input type={show ? 'text' : 'password'} value={key} onChange={(e) => setKeyInput(e.target.value)} autoComplete="off" placeholder="Paste the key" style={{ paddingRight: '4.5rem' }} />
            <button type="button" className="btn sm" style={{ position: 'absolute', right: '.35rem', top: '50%', transform: 'translateY(-50%)' }} onClick={() => setShow(!show)}>{show ? 'Hide' : 'Show'}</button>
          </div>
          <div className="row" style={{ marginTop: '.8rem' }}>
            <button type="submit" className="btn primary" disabled={check.busy}>{check.busy ? 'Checking…' : 'Save and check'}</button>
            {getKey() && <button type="button" className="btn" onClick={() => { setKey(''); setKeyInput(''); check.run(async () => null) }}>Forget the key</button>}
          </div>
          {check.error && <div style={{ marginTop: '.8rem' }}><ErrorBox error={check.error} /></div>}
          {check.data && <div className="notice ok" style={{ marginTop: '.8rem' }}>The key works. Admin features are unlocked in this browser.</div>}
        </form>
        <div className="card">
          <h2>Alert webhook</h2>
          <p className="muted" style={{ marginTop: 0, fontSize: '.92rem' }}>Posts critical findings and tripwires to a URL you choose (Slack, Discord or your own endpoint).</p>
          {!getKey() ? <p className="muted">Add the admin key first.</p> : (
            <>
              <label className="f">Webhook URL<input type="url" value={url || hook.data?.config?.url || ''} onChange={(e) => setUrl(e.target.value)} placeholder="https://hooks.example.com/…" /></label>
              <div className="row" style={{ marginTop: '.8rem' }}>
                <button type="button" className="btn primary" disabled={saveHook.busy} onClick={() => saveHook.run(() => api('/webhooks/config', { body: { url: url.trim() } }))}>Save</button>
                <button type="button" className="btn" disabled={testHook.busy} onClick={() => testHook.run(() => api('/webhooks/test', { body: {} }))}>Send a test</button>
              </div>
              {(saveHook.error || testHook.error) && <div style={{ marginTop: '.8rem' }}><ErrorBox error={(saveHook.error || testHook.error)!} /></div>}
              {saveHook.data && <div className="notice ok" style={{ marginTop: '.8rem' }}>Webhook saved.</div>}
              {testHook.data && <div className="notice ok" style={{ marginTop: '.8rem' }}>{testHook.data.message ?? 'Test sent.'}</div>}
            </>
          )}
        </div>
      </div>
    </>
  )
}
