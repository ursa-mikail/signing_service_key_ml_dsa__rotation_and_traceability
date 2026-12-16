import { useEffect } from 'react';
import { api, fmtAgo, fmtTime } from '../lib.js';
import { RelatedQuestions } from '../continuity.jsx';
import { Page, Notice, Badge, useAsync } from '../components.jsx';
import { SEV } from '../continuity.jsx';

export default function Notices({ ctx }) {
  const { go } = ctx;
  const r = useAsync(() => api('/v1/notices'), []);
  useEffect(() => { const id = setInterval(r.reload, 10000); return () => clearInterval(id); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const d = r.data;
  return (
    <Page title="Notices" lead="Everything you need to know or do about keys, rotation and verifiers, with a next step and a deadline. Nothing here should ever be discovered by a failed verification."
      actions={<button className="btn" onClick={r.reload}>Refresh</button>}>
      <RelatedQuestions area="ux" label="User experience" />
      {r.error && <Notice kind="bad">{r.error.message}</Notice>}
      {d && (
        <>
          <p className="sevline">
            <Badge kind="bad">{d.critical} critical</Badge> <Badge kind="warn">{d.warning} warning</Badge> <Badge kind="info">{d.info} info</Badge>
            <span className="muted"> · updated {fmtAgo(d.now)}</span>
          </p>
          {d.critical + d.warning === 0 && <Notice kind="ok" title="Nothing needs your attention">Signing is available, rotation is on track and no verifier is behind.</Notice>}
          <ul className="notices">
            {d.notices.map((n) => (
              <li key={n.id} className={`nt ${n.severity}`}>
                <div className="nt-head"><Badge kind={SEV[n.severity]}>{n.severity}</Badge> <b>{n.title}</b></div>
                <p>{n.detail}</p>
                <p className="nt-do"><b>Do this:</b> {n.action}</p>
                <div className="row-actions">
                  {n.deadline && <span className="muted">Deadline {fmtTime(n.deadline)} ({fmtAgo(n.deadline)})</span>}
                  {n.page && <button className="btn tiny" onClick={() => go(n.page)}>Open {n.page === 'consumers' ? 'verifiers' : n.page} →</button>}
                </div>
              </li>
            ))}
          </ul>

          <h2>What changed recently</h2>
          {d.changes.length === 0 ? <p className="empty">No key or rotation changes yet.</p> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>When</th><th>What happened</th><th>What it means for you</th><th>By</th></tr></thead>
                <tbody>
                  {d.changes.map((c) => (
                    <tr key={c.seq}>
                      <td>{fmtTime(c.time)}<br /><span className="muted">{fmtAgo(c.time)}</span></td>
                      <td><b>{c.summary || c.action}</b></td>
                      <td>{c.meaning}</td>
                      <td>{c.actor}<br /><a href={`#audit?subject=${encodeURIComponent(c.subject)}`} className="muted">event #{c.seq}</a></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Page>
  );
}
