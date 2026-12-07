import { api } from '../api'
import { ErrorBox, fmtDate, Loading, PageHead, useAction, useFetch } from '../components/ui'

export default function Ledger() {
  const ledger = useFetch<any>('/forensics/ledger')
  const check = useAction<any>()
  const blocks = [...(ledger.data?.ledger ?? [])].reverse()
  const v = check.data
  return (
    <>
      <PageHead title="Forensic ledger" intro="Every finished scan is appended with the hash of the entry before it and signed with a key that never leaves the server. Editing, deleting or reordering an entry breaks verification.">
        <button type="button" className="btn primary" disabled={check.busy} onClick={() => check.run(() => api('/forensics/verify', { method: 'POST', body: {} }))}>{check.busy ? 'Verifying…' : '⛓ Verify the chain'}</button>
      </PageHead>
      <div className="stack">
        {check.error && <ErrorBox error={check.error} />}
        {v && (v.valid
          ? <div className="notice ok"><strong>Intact.</strong> {v.blocks_verified} entries. Every hash links to the entry before it and every Ed25519 signature checks out.</div>
          : <div className="notice err"><strong>Tampering detected.</strong> {v.error}</div>)}
        {ledger.loading && !ledger.data && <Loading what="the ledger" />}
        {ledger.error && <ErrorBox error={ledger.error} retry={ledger.reload} />}
        {ledger.data && (
          <div className="card">
            <p className="muted" style={{ marginTop: 0, fontSize: '.88rem' }}>Public key <span className="mono">{ledger.data.public_key}</span></p>
            <div className="tablewrap">
              <table>
                <thead><tr><th className="num">#</th><th>Date</th><th>Target</th><th>Verdict</th><th>Hash</th></tr></thead>
                <tbody>
                  {blocks.map((b) => (
                    <tr key={b.block_hash}>
                      <td className="num">{b.block_index}</td><td>{fmtDate(b.timestamp)}</td><td className="mono">{b.target}</td>
                      <td>{b.posture_verdict}</td><td className="mono" title={b.block_hash}>{String(b.block_hash).slice(0, 16)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </>
  )
}
