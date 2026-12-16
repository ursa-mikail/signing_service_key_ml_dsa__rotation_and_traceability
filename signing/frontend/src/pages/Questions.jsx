import { useMemo, useState } from 'react';
import { Page, Badge } from '../components.jsx';
import { AREAS, ALL, BIG, COUNTS } from '../questions.js';

const WORD = { yes: 'Covered', partial: 'Partly covered', no: 'Not covered' };
const KIND = { yes: 'ok', partial: 'warn', no: 'bad' };
const PAGE_NAME = { start: 'Start here', notices: 'Notices', find: 'Find', keys: 'Keys', rotation: 'Rotation', consumers: 'Verifiers', sign: 'Sign', signatures: 'Signatures', verify: 'Verify', trust: 'Trust bundle', audit: 'Audit trail' };

function Steps({ steps, go }) {
  return (
    <ol className="qsteps">
      {steps.map(([t, d, p], i) => (
        <li key={i}><b>{t}.</b> {d} {p && <button className="btn tiny" onClick={() => go(p)}>{PAGE_NAME[p]} →</button>}</li>
      ))}
    </ol>
  );
}

export default function Questions({ ctx, params }) {
  const { go } = ctx;
  const [status, setStatus] = useState(params?.get('status') ?? '');
  const [area, setArea] = useState(params?.get('area') ?? '');
  const [text, setText] = useState('');
  const shown = useMemo(() => {
    const t = text.trim().toLowerCase();
    return AREAS.filter((a) => !area || a.id === area).map((a) => ({ ...a, items: a.items.filter((i) => (!status || i.status === status) && (!t || (i.q + ' ' + i.a).toLowerCase().includes(t))) })).filter((a) => a.items.length);
  }, [status, area, text]);
  const n = shown.reduce((s, a) => s + a.items.length, 0);

  return (
    <Page title="Questions & answers" lead={`Every question to ask of an ML-DSA signing service, answered for this one. ${ALL.length} questions: ${COUNTS.yes} covered, ${COUNTS.partial} partly covered, ${COUNTS.no} not covered. Nothing is hidden: the "not covered" ones are your to-do list before production.`}>
      <h2 id="big">Your five big questions</h2>
      {BIG.map((b) => (
        <article className="card big" key={b.id}>
          <h3>{b.q}</h3>
          {b.a && <p>{b.a}</p>}
          {b.steps && <Steps steps={b.steps} go={go} />}
          {b.emergency && <p className="muted">{b.emergency}</p>}
          {b.page && <button className="btn tiny" onClick={() => go(b.page)}>Open {PAGE_NAME[b.page]} →</button>}
        </article>
      ))}

      <h2 id="all">All {ALL.length} questions</h2>
      <div className="filters">
        <input aria-label="Search questions" placeholder="Search questions and answers…" value={text} onChange={(e) => setText(e.target.value)} />
        <select aria-label="Area" value={area} onChange={(e) => setArea(e.target.value)}><option value="">All areas</option>{AREAS.map((a) => <option key={a.id} value={a.id}>{a.title}</option>)}</select>
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Any status</option><option value="yes">Covered</option><option value="partial">Partly covered</option><option value="no">Not covered</option></select>
      </div>
      <p className="muted">{n} shown.{status || area || text ? ' ' : ''}{(status || area || text) && <button className="btn tiny" onClick={() => { setStatus(''); setArea(''); setText(''); }}>Clear filters</button>}</p>
      {shown.map((a) => (
        <section key={a.id} className="qarea" aria-label={a.title}>
          <h3>{a.title}</h3>
          <ul className="qlist">
            {a.items.map((i, k) => (
              <li key={k} className={`q ${i.status}`}>
                <div className="q-head"><Badge kind={KIND[i.status]}>{WORD[i.status]}</Badge> <b>{i.q}</b></div>
                <p>{i.a}</p>
                {i.page && <button className="btn tiny" onClick={() => go(i.page)}>See it in {PAGE_NAME[i.page]} →</button>}
              </li>
            ))}
          </ul>
        </section>
      ))}
    </Page>
  );
}
