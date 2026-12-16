import { useState } from 'react';
import { api, fmtAgo, fmtTime } from '../lib.js';
import { RelatedQuestions } from '../continuity.jsx';
import { Page, Notice, Field, Copy, Mono, useAsync } from '../components.jsx';
import { ConsumerStatus, ReadinessCard } from '../continuity.jsx';

export default function Consumers({ ctx }) {
  const { go } = ctx;
  const r = useAsync(() => api('/v1/consumers'), []);
  const [f, setF] = useState({ name: '', kind: 'verifier', contact: '', description: '' });
  const [err, setErr] = useState('');
  const [ok, setOk] = useState('');
  const [tick, setTick] = useState(0);
  const list = r.data?.consumers ?? [];
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

  const add = async (e) => {
    e.preventDefault(); setErr(''); setOk('');
    try { await api('/v1/consumers', { method: 'POST', body: f }); setOk(`Registered ${f.name}.`); setF({ name: '', kind: 'verifier', contact: '', description: '' }); r.reload(); setTick(tick + 1); } catch (x) { setErr(x.message); }
  };
  const remove = async (name) => {
    if (!confirm(`Stop tracking “${name}”? It will no longer be counted when checking whether a rotation is safe.`)) return;
    setErr(''); setOk('');
    try { await api('/v1/consumers/remove', { method: 'POST', body: { name } }); r.reload(); setTick(tick + 1); } catch (x) { setErr(x.message); }
  };
  const host = `${location.protocol}//${location.hostname}:8481`;
  const curl = `curl -s -H 'X-Consumer: my-ci-runner' ${host}/v1/trust-bundle`;
  const cli = './mldsa cli trust fetch --consumer my-ci-runner --out ./trust';

  return (
    <Page title="Verifiers" lead="The services, pipelines and people that rely on the trust bundle. When they check in, the service knows who has already learned about the next key and who has not, so a rotation never surprises anyone.">
      <RelatedQuestions area="rotation" label="Rotation design" />
      {err && <Notice kind="bad">{err}</Notice>}
      {ok && <Notice kind="ok">{ok}</Notice>}
      <ReadinessCard key={tick} go={go} compact />

      <h2>Registered verifiers</h2>
      {list.length === 0 && !r.loading ? <p className="empty">No verifiers yet. Register one below, or let a verifier register itself by fetching the bundle with a name (see “How a verifier checks in”).</p> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Verifier</th><th>Status</th><th>Last check-in</th><th>Trust version</th><th>Contact</th><th></th></tr></thead>
            <tbody>
              {list.map((c) => (
                <tr key={c.name}>
                  <td><b>{c.name}</b>{c.auto_registered && <span className="muted"> · auto-registered</span>}<br /><span className="muted">{c.kind}{c.description ? ` — ${c.description}` : ''}</span></td>
                  <td><ConsumerStatus status={c.status} /><br /><span className="muted">{c.detail}</span></td>
                  <td>{c.last_seen_at ? <>{fmtTime(c.last_seen_at)}<br /><span className="muted">{fmtAgo(c.last_seen_at)} · {c.fetch_count} fetches</span></> : '—'}</td>
                  <td>{c.last_seen_version || '—'}</td>
                  <td>{c.contact || '—'}</td>
                  <td><button className="btn tiny danger" onClick={() => remove(c.name)}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <form className="card" onSubmit={add}>
        <h3>Register a verifier</h3>
        <div className="grid2">
          <Field label="Name" hint="Letters, digits, . _ - · this is what it sends as X-Consumer"><input required value={f.name} onChange={set('name')} placeholder="release-gate" pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,62}" /></Field>
          <Field label="Kind"><select value={f.kind} onChange={set('kind')}><option>verifier</option><option>ci-pipeline</option><option>service</option><option>person</option><option>other</option></select></Field>
          <Field label="Who to tell (optional)" hint="Team, email or channel to notify when its key set changes"><input value={f.contact} onChange={set('contact')} maxLength={200} /></Field>
          <Field label="What it verifies (optional)"><input value={f.description} onChange={set('description')} maxLength={500} /></Field>
        </div>
        <button className="btn primary">Register</button>
      </form>

      <h2>How a verifier checks in</h2>
      <p>Every time a verifier refreshes its trust bundle it names itself. That is all the service needs to know it has caught up. No agent, no extra port.</p>
      <div className="grid2">
        <div className="card"><h3>REST</h3><pre className="pem">{curl}</pre><Copy text={curl} /></div>
        <div className="card"><h3>CLI</h3><pre className="pem">{cli}</pre><Copy text={cli} /> <p className="muted">or set <Mono>SIGNCTL_CONSUMER</Mono></p></div>
      </div>
      <p className="muted">Over gRPC send the <Mono>x-consumer</Mono> metadata key. Unknown names are registered automatically on their first fetch.</p>
    </Page>
  );
}
