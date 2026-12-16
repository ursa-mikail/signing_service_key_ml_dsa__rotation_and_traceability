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
import Monitoring from './pages/Monitoring.jsx';
import { Notice } from './components.jsx';

const NAV = [
  ['start', 'Start here', Start], ['keys', 'Keys', Keys], ['rotation', 'Rotation', Rotation], ['sign', 'Sign', Sign],
  ['signatures', 'Signatures', Signatures], ['verify', 'Verify', Verify], ['trust', 'Trust bundle', Trust], ['audit', 'Audit trail', Audit], ['monitoring', 'Monitoring', Monitoring],
];

function useRoute() {
  const parse = () => { const [p, q = ''] = (location.hash.slice(1) || 'start').split('?'); return { page: p || 'start', params: new URLSearchParams(q) }; };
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

  const reloadKeys = useCallback(async () => setKeys((await api('/v1/keys')).keys ?? []), []);
  useEffect(() => { (async () => { try { setConfig(await api('/v1/config')); await reloadKeys(); } catch (e) { setFatal(e.message); } })(); }, [reloadKeys]);

  const Cur = (NAV.find((n) => n[0] === route.page) ?? NAV[0])[2];
  const ctx = { config, keys, reloadKeys, go };

  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand"><svg width="26" height="26" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="currentColor" /><path d="M8 21l5-10 4 7 3-5 4 8" stroke="#EFF2F0" strokeWidth="2.4" fill="none" strokeLinejoin="round" strokeLinecap="round" /></svg><span>ML-DSA<br />Signer</span></div>
        <nav aria-label="Main">
          {NAV.map(([id, label]) => <a key={id} href={`#${id}`} className={route.page === id ? 'on' : ''} aria-current={route.page === id ? 'page' : undefined}>{label}</a>)}
        </nav>
        <label className="who">Acting as
          <input value={who} onChange={(e) => { setWho(e.target.value); actor.set(e.target.value); }} aria-describedby="who-h" />
          <small id="who-h">Demo identity — sent as <code>X-Actor</code> and written to the audit log. Put real authentication in front for production.</small>
        </label>
      </aside>
      <main>
        <div className="demo-bar" role="note">Demo build — private keys are stored in Postgres. Production signing keys belong in an HSM.</div>
        {fatal ? <Notice kind="bad" title="Cannot reach the API">{fatal}. Is the backend up? Try <code>./mldsa status</code>.</Notice>
          : !config ? <p className="empty">Loading…</p>
          : <Cur ctx={ctx} params={route.params} />}
      </main>
    </div>
  );
}
