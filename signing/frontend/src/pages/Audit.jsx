import { Fragment, useState } from 'react';
import { api, download, fmtTime, short } from '../lib.js';
import { Page, Notice, Mono, Badge, useAsync } from '../components.jsx';

const ACTIONS = ['KEY_CREATED', 'KEY_ROTATED', 'ROTATION_POLICY_CHANGED', 'ROTATION_HALTED', 'ROTATION_RESUMED', 'KEY_RETIRED', 'KEY_REVOKED', 'TRUST_BUNDLE_FETCHED', 'TRUST_ROOT_CREATED', 'SIGN_SUCCEEDED', 'SIGN_REJECTED', 'VERIFICATION_MATERIAL_FETCHED', 'VERIFY_CALLED', 'AUDIT_CHAIN_VERIFIED'];
const kind = (a) => (a === 'SIGN_REJECTED' || a === 'KEY_REVOKED' ? 'bad' : a === 'SIGN_SUCCEEDED' || a === 'KEY_CREATED' ? 'ok' : 'neutral');

export default function Audit({ params }) {
  const [action, setAction] = useState('');
  const [subject, setSubject] = useState(params.get('subject') ?? '');
  const [open, setOpen] = useState(null);
  const [chain, setChain] = useState(null);
  const [err, setErr] = useState('');
  const list = useAsync(() => api(`/v1/audit?limit=200&action=${action}&subjectId=${encodeURIComponent(subject)}`), [action, subject]);
  const events = list.data?.events ?? [];

  const verify = async () => { setErr(''); try { setChain(await api('/v1/audit/verify', { method: 'POST' })); list.reload(); } catch (e) { setErr(e.message); } };
  const exportAll = async () => {
    const d = await api('/v1/audit?limit=1000');
    download('audit-events.ndjson', [...d.events].reverse().map((e) => JSON.stringify(e)).join('\n'), 'application/x-ndjson');
  };

  return (
    <Page title="Audit trail" lead="Append-only and hash-chained: each event commits to the one before it. Edit or delete any row and the chain check pinpoints where."
      actions={<><button className="btn primary" onClick={verify}>Verify hash chain</button><button className="btn" onClick={exportAll}>Export NDJSON</button></>}>
      {err && <Notice kind="bad">{err}</Notice>}
      {chain && <Notice kind={chain.valid ? 'ok' : 'bad'} title={chain.valid ? 'Chain intact' : `Chain BROKEN at event #${chain.firstBadSeq}`}>{chain.message}{chain.headHash && <><br />Head hash: <Mono>{chain.headHash}</Mono> — record it somewhere outside this database to anchor the log.</>}</Notice>}
      <div className="filters">
        <select aria-label="Action" value={action} onChange={(e) => setAction(e.target.value)}><option value="">All actions</option>{ACTIONS.map((a) => <option key={a}>{a}</option>)}</select>
        <input aria-label="Subject id" placeholder="Filter by signature / key id…" value={subject} onChange={(e) => setSubject(e.target.value.trim())} />
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>#</th><th>When</th><th>Action</th><th>Who</th><th>Subject</th><th>Hash</th></tr></thead>
          <tbody>
            {events.map((e) => (
              <Fragment key={e.seq}>
                <tr key={e.seq} className="clickable" tabIndex={0} onClick={() => setOpen(open === e.seq ? null : e.seq)} onKeyDown={(k) => k.key === 'Enter' && setOpen(open === e.seq ? null : e.seq)}>
                  <td>{e.seq}</td><td>{fmtTime(e.time)}</td><td><Badge kind={kind(e.action)}>{e.action}</Badge></td><td>{e.actor}<br /><span className="muted">{e.clientAddr}</span></td>
                  <td><Mono>{short(e.subjectId, 12)}</Mono></td><td><Mono>{e.hash.slice(0, 10)}</Mono></td>
                </tr>
                {open === e.seq && (
                  <tr key={e.seq + 'd'}><td colSpan={6}>
                    <pre className="pem">{JSON.stringify(JSON.parse(e.detailsJson), null, 2)}</pre>
                    <dl className="kv"><dt>prev_hash</dt><dd><Mono className="wrap">{e.prevHash}</Mono></dd><dt>hash</dt><dd><Mono className="wrap">{e.hash}</Mono></dd><dt>event id</dt><dd><Mono>{e.eventId}</Mono></dd></dl>
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
        {!list.loading && events.length === 0 && <p className="empty">No events match.</p>}
      </div>
    </Page>
  );
}
