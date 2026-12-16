import { useState } from 'react';
import { api, download, fmtBytes, fmtTime, hex, typeLabel, modeLabel, TARGET_TYPES, fromB64 } from '../lib.js';
import { RelatedQuestions } from '../continuity.jsx';
import { Page, Notice, Mono, Copy, Badge, useAsync } from '../components.jsx';
import { TracePanel } from '../continuity.jsx';

export default function Signatures({ ctx }) {
  const { config, keys, go } = ctx;
  const [q, setQ] = useState('');
  const [tt, setTt] = useState('');
  const [kid, setKid] = useState('');
  const [sel, setSel] = useState(null);
  const [vm, setVm] = useState(null);
  const [err, setErr] = useState('');
  const list = useAsync(() => api(`/v1/signatures?limit=100&q=${encodeURIComponent(q)}&targetType=${tt}&keyId=${kid}`), [q, tt, kid, keys.length]);
  const hashName = (h) => config?.hashes?.find((x) => x.algorithm === h)?.name;

  const open = async (s) => {
    setSel(s); setVm(null); setErr('');
    try { setVm(await api(`/v1/verification-material?signatureId=${s.signatureId}`)); } catch (e) { setErr(e.message); }
  };

  return (
    <Page title="Signatures" lead="Every signature the service has produced — who asked, for what, with which key. Select one to get its verification material.">
      <RelatedQuestions area="trace" label="Traceability" />
      <div className="filters">
        <input aria-label="Search by target name" placeholder="Search target name…" value={q} onChange={(e) => setQ(e.target.value)} />
        <select aria-label="Target type" value={tt} onChange={(e) => setTt(e.target.value)}><option value="">All types</option>{TARGET_TYPES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}</select>
        <select aria-label="Key" value={kid} onChange={(e) => setKid(e.target.value)}><option value="">All keys</option>{keys.map((k) => <option key={k.keyId} value={k.keyId}>{k.label || k.keyId}</option>)}</select>
      </div>
      {list.error && <Notice kind="bad">{list.error.message}</Notice>}
      <div className="split">
        <div className="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Target</th><th>Method</th><th>By</th><th>#</th></tr></thead>
            <tbody>
              {(list.data?.signatures ?? []).map((s) => (
                <tr key={s.signatureId} className={`clickable ${sel?.signatureId === s.signatureId ? 'sel' : ''}`} tabIndex={0} onClick={() => open(s)} onKeyDown={(e) => e.key === 'Enter' && open(s)}>
                  <td>{fmtTime(s.createdAt)}</td>
                  <td><b>{s.target.name}</b><br /><span className="muted">{typeLabel(s.target.type)}{s.target.service ? ` → ${s.target.service}` : ''}</span></td>
                  <td>{modeLabel(s.mode)}{s.mode === 'SIGNING_MODE_HASH_ML_DSA' && <><br /><span className="muted">{hashName(s.hashAlgorithm)}</span></>}</td>
                  <td>{s.actor}</td>
                  <td>{s.auditSeq}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!list.loading && (list.data?.signatures ?? []).length === 0 && <p className="empty">Nothing signed yet{q || tt || kid ? ' matching those filters' : ''}.</p>}
        </div>

        {sel && (
          <aside className="detail" aria-label="Signature details">
            <h2>{sel.target.name}</h2>
            <dl className="kv">
              <dt>Signature</dt><dd><Mono>{sel.signatureId}</Mono></dd>
              <dt>Key</dt><dd><Mono>{sel.keyId}</Mono></dd>
              <dt>Signed</dt><dd>{fmtTime(sel.createdAt)} by {sel.actor}</dd>
              <dt>Digest</dt><dd><Mono className="wrap">{hex(fromB64(sel.targetDigest.value))}</Mono><br /><span className="muted">{sel.mode === 'SIGNING_MODE_PURE' ? 'SHA-256 for audit only — the full content was signed' : hashName(sel.targetDigest.algorithm) + ' — this exact digest is inside M′'} · {fmtBytes(sel.targetDigest.sourceSizeBytes)}</span></dd>
              {sel.context && <><dt>Context</dt><dd><Mono>{atob(sel.context) || '(empty)'}</Mono></dd></>}
              {sel.reason && <><dt>Reason</dt><dd>{sel.reason}</dd></>}
              {sel.target.uri && <><dt>URI</dt><dd>{sel.target.uri}</dd></>}
              {Object.keys(sel.target.labels ?? {}).length > 0 && <><dt>Labels</dt><dd>{Object.entries(sel.target.labels).map(([k, v]) => <Badge key={k}>{k}={v}</Badge>)}</dd></>}
            </dl>
            {err && <Notice kind="bad">{err}</Notice>}
            <TracePanel key={sel.signatureId} signatureId={sel.signatureId} />
            {vm && (
              <>
                {vm.notes.map((n, i) => <Notice key={i} kind={n.startsWith('⚠') ? 'warn' : 'info'}>{n}</Notice>)}
                <div className="row-actions">
                  <button className="btn primary" onClick={() => download(`${sel.signatureId}.mldsa.json`, vm.bundleJson)}>Download bundle</button>
                  <Copy text={vm.bundleJson} label="Copy bundle JSON" />
                  <button className="btn" onClick={() => go(`verify?sig=${sel.signatureId}`)}>Verify…</button>
                  <button className="btn" onClick={() => go(`audit?subject=${sel.signatureId}`)}>Audit trail</button>
                </div>
                <details><summary>Public key (PEM) · fingerprint {vm.key.fingerprintSha256.slice(0, 16)}…</summary><pre className="pem">{vm.key.publicKeyPem}</pre></details>
                {vm.mPrime && <details><summary>M′ that was signed ({atob(vm.mPrime).length} bytes)</summary><pre className="pem">{hex(fromB64(vm.mPrime))}</pre></details>}
                <details><summary>Offline-verification bundle</summary><pre className="pem">{vm.bundleJson}</pre></details>
              </>
            )}
          </aside>
        )}
      </div>
    </Page>
  );
}
