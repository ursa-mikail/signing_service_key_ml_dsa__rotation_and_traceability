import { useCallback, useEffect, useState } from 'react';
import { api, actor } from './lib.js';
import Start from './pages/Start.jsx';
import Keys from './pages/Keys.jsx';
import Sign from './pages/Sign.jsx';
import Signatures from './pages/Signatures.jsx';
import Verify from './pages/Verify.jsx';
import Audit from './pages/Audit.jsx';
import Trust from './pages/Trust.jsx';
import Rotation from './pages/Rotation.jsx';
import Notices from './pages/Notices.jsx';
import Consumers from './pages/Consumers.jsx';
import Questions from './pages/Questions.jsx';
import Demo from './pages/Demo.jsx';
import Find from './pages/Find.jsx';
import { SearchBox } from './search.jsx';
import { Notice } from './components.jsx';

const NAV = [
  ['demo', 'Guided demo', Demo], ['start', 'Start here', Start], ['find', 'Find', Find], ['notices', 'Notices', Notices], ['keys', 'Keys', Keys], ['rotation', 'Rotation', Rotation], ['consumers', 'Verifiers', Consumers],
  ['sign', 'Sign', Sign], ['signatures', 'Signatures', Signatures], ['verify', 'Verify', Verify], ['trust', 'Trust bundle', Trust], ['audit', 'Audit trail', Audit], ['questions', 'Questions & answers', Questions],
];

function useRoute() {
  const parse = () => { const [p, q = ''] = (location.hash.slice(1) || (localStorage.getItem('demoSeen') ? 'start' : 'demo')).split('?'); return { page: p || 'start', params: new URLSearchParams(q) }; };
  const [r, setR] = useState(parse);
  useEffect(() => { const f = () => setR(parse()); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f); }, []);
  return [r, (to) => { location.hash = to; }];
}

export default function App() {
  const [route, go] = useRoute();
  const [config, setConfig] = useState(null);
  const [keys, setKeys] = useState([]);
  const [fatal, setFatal] = useState('');
  const [who, setWho] = useState(actor.get());
  const [feed, setFeed] = useState(null);

  const reloadKeys = useCallback(async () => setKeys((await api('/v1/keys')).keys ?? []), []);
  useEffect(() => { (async () => { try { setConfig(await api('/v1/config')); await reloadKeys(); } catch (e) { setFatal(e.message); } })(); }, [reloadKeys]);

  // the notices badge: poll quietly so nobody misses a change
  useEffect(() => {
    let live = true;
    const load = () => api('/v1/notices').then((d) => live && setFeed(d), () => {});
    load();
    const id = setInterval(load, 15000);
    return () => { live = false; clearInterval(id); };
  }, [route.page]);

  const Cur = (NAV.find((n) => n[0] === route.page) ?? NAV[0])[2];
  const ctx = { config, keys, reloadKeys, go, feed };

  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand"><svg width="26" height="26" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="currentColor" /><path d="M8 21l5-10 4 7 3-5 4 8" stroke="#EFF2F0" strokeWidth="2.4" fill="none" strokeLinejoin="round" strokeLinecap="round" /></svg><span>ML-DSA<br />Signer</span></div>
        <nav aria-label="Main">
          {NAV.map(([id, label]) => {
            const n = id === 'notices' && feed ? feed.critical + feed.warning : 0;
            return <a key={id} href={`#${id}`} className={route.page === id ? 'on' : ''} aria-current={route.page === id ? 'page' : undefined}>{label}{n > 0 && <span className={`navbadge ${feed.critical ? 'crit' : ''}`} aria-label={`${n} items need attention`}>{n}</span>}</a>;
          })}
        </nav>
        <label className="who">Acting as
          <input value={who} onChange={(e) => { setWho(e.target.value); actor.set(e.target.value); }} aria-describedby="who-h" />
          <small id="who-h">Demo identity — sent as <code>X-Actor</code> and written to the audit log. Put real authentication in front for production.</small>
        </label>
      </aside>
      <main>
        {route.page !== 'demo' && !fatal && <div className="topbar"><SearchBox go={go} /></div>}
        <div className="demo-bar" role="note">Demo build — private keys are stored in Postgres. Production signing keys belong in an HSM.</div>
        {route.page === 'demo' ? <Demo ctx={ctx} key="demo" />
          : fatal ? <Notice kind="bad" title="Cannot reach the API">{fatal}. Is the backend up? Try <code>./mldsa status</code>.</Notice>
          : !config ? <p className="empty">Loading…</p>
          : <Cur ctx={ctx} params={route.params} key={route.page} />}
      </main>
    </div>
  );
}
