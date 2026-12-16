import { useEffect, useState } from 'react';
import { Page, Notice, Badge } from '../components.jsx';
import { INIT, ACTIONS, apply, readiness, traceOf, notices, impactRotate, impactRevoke, clock } from '../demoSim.js';

const STATE_KIND = { pending: 'info', active: 'ok', retiring: 'warn', retired: 'neutral', revoked: 'bad' };
const STATE_WORD = { pending: 'Pending', active: 'Active', retiring: 'Retiring', retired: 'Retired', revoked: 'Revoked' };
const SEV = { critical: 'bad', warning: 'warn', info: 'info' };
const WORD = { pass: 'Yes', warn: 'Yes, with a note', fail: 'No' };

// ───────────────────────── panels ─────────────────────────
function KeysPanel({ s }) {
  if (!s.keys.length) return <p className="muted">No keys yet.</p>;
  return (
    <div className="table-wrap"><table>
      <thead><tr><th>Key</th><th>State</th><th>May sign</th><th>Verifiers learned of it at</th><th>Why it stopped</th></tr></thead>
      <tbody>{s.keys.map((k) => (
        <tr key={k.id}>
          <td><b>{k.label}</b>{k.state === 'active' && <> <Badge kind="primary">★ Primary</Badge></>}</td>
          <td><Badge kind={STATE_KIND[k.state]}>{STATE_WORD[k.state]}</Badge></td>
          <td className="win">{k.from == null ? 'not yet' : `${clock(k.from)} → ${k.until == null ? 'open' : clock(k.until)}`}</td>
          <td>trust version {k.publishedVersion}</td>
          <td>{k.endReason ? <><Badge kind={k.endReason === 'revoked' ? 'bad' : 'neutral'}>{k.endReason === 'rotated' ? 'routine rotation' : k.endReason}</Badge> {k.endNote}</> : '—'}</td>
        </tr>))}</tbody>
    </table></div>
  );
}

function VerifiersPanel({ s }) {
  const r = readiness(s);
  const need = r.pending ? r.required : s.trust;
  return (
    <div>
      <p className="muted">The service’s trust bundle is at <b>version {s.trust}</b>. Each verifier holds the version it last downloaded.</p>
      <ul className="rd-list">{r.rows.map((v) => (
        <li key={v.name}><Badge kind={s.vers[v.name] >= need ? 'ok' : 'warn'}>{s.vers[v.name] >= need ? 'Up to date' : 'Behind'}</Badge> <b>{v.name}</b> <span className="muted">holds version {s.vers[v.name]}{s.vers[v.name] < need ? `, needs ${need}` : ''}</span></li>))}
      </ul>
      {r.pending && <Notice kind={r.verdict === 'safe' ? 'ok' : 'warn'} title={r.verdict === 'safe' ? 'Safe to rotate' : 'Wait: not safe to rotate yet'}>{r.msg}</Notice>}
    </div>
  );
}

function TracesPanel({ s }) {
  if (!s.sigs.length) return <p className="muted">Nothing signed yet.</p>;
  return (
    <div className="dtraces">{s.sigs.map((g) => {
      const t = traceOf(s, g);
      return (
        <section key={g.id} className="dtrace">
          <h4>{g.id}: {g.name} <span className="muted">signed with {t.key.label} at {clock(g.t)}</span></h4>
          <div className="verdicts">
            {[['Was the key allowed to sign then?', t.validThen], ['Is the signature mathematically right?', t.math], ['Would a verifier accept it today?', t.accepted]].map(([q, v]) => (
              <div key={q} className={`verdict ${v.status}`}><span className="verdict-q">{q}</span><b>{WORD[v.status]}</b><span>{v.text}</span></div>))}
          </div>
        </section>);
    })}</div>
  );
}

const NoticesPanel = ({ s }) => {
  const n = notices(s);
  if (!n.length) return <Notice kind="ok" title="Nothing needs attention">Signing works, and every verifier is up to date.</Notice>;
  return <ul className="notices">{n.map((x, i) => <li key={i} className={`nt ${x.sev}`}><div className="nt-head"><Badge kind={SEV[x.sev]}>{x.sev}</Badge> <b>{x.title}</b></div><p className="nt-do"><b>Do this:</b> {x.todo}</p></li>)}</ul>;
};

const ImpactPanel = ({ lines, title }) => <Notice kind="info" title={title}><ul className="impact-list">{lines.map((l, i) => <li key={i}>{l}</li>)}</ul></Notice>;

// ───────────────────────── the story ─────────────────────────
const SCENES = [
  { title: 'Who is who', actions: ['createA'], show: ['keys', 'verifiers'],
    story: ['A **signing service** makes signatures with a **key**. **Verifiers** (your build pipeline, a gateway…) check those signatures against a list of trusted keys that they download, the **trust bundle**.', 'The hard part of key management is changing keys without breaking anyone. This demo walks through exactly that, one step at a time, with fake data you cannot break.'],
    after: () => ['Key A exists and is the primary key. Both verifiers downloaded the trust bundle (version 1) and now trust Key A.'],
    why: 'Every key has a state (Pending, Active, Retiring, Retired, Revoked), a window in which it may sign, and a trust version: the first bundle that told verifiers about it.', real: [['Keys', 'keys']] },
  { title: 'Sign something', actions: ['signS1'], show: ['keys', 'traces'],
    story: ['Sign a release file. The service records which key signed it, who asked and when.'],
    after: () => ['Signature S1 is tied to Key A. Remember it: we come back to S1 after the rotation, and again after a compromise.', 'Look at the three answers below. They are three different questions, and later they will not always agree.'],
    why: 'A signature is only evidence if, years later, you can say which key made it and whether that key was allowed to.', real: [['Sign', 'sign'], ['Signatures', 'signatures']] },
  { title: 'Publish the next key first', actions: ['publishB'], show: ['keys', 'verifiers'],
    story: ['Never switch to a key that verifiers have not heard of. So publish Key B first, as **Pending**: it appears in the trust bundle but it cannot sign.'],
    after: () => ['The trust bundle is now version 2, but both verifiers still hold version 1: they have **not** heard of Key B.', 'Look at “Safe to rotate?”: it says wait, and names who is behind.'],
    why: 'This is how you avoid a “rotation gap”: signatures made under a key that verifiers do not trust yet.', real: [['Keys', 'keys'], ['Verifiers', 'consumers']] },
  { title: 'Let the verifiers catch up', actions: ['fetchCI', 'fetchEdge'], show: ['verifiers', 'notices'],
    story: ['Each verifier downloads the new bundle. Press both buttons and watch the verdict change.'],
    after: (s) => (s.done.fetchCI && s.done.fetchEdge ? ['Both verifiers hold version 2, which lists Key B. It is now safe to rotate.'] : ['One verifier is still behind. Rotating now would surprise it: it would reject signatures from Key B.']),
    why: 'In the real service a verifier names itself when it fetches the bundle (X-Consumer header, or signctl trust fetch --consumer), so this screen is filled in automatically.', real: [['Verifiers', 'consumers']] },
  { title: 'Rotate', actions: ['rotate'], show: ['keys', 'impact-rotate', 'verifiers'],
    story: ['Before you rotate, the service shows what it will do. Read it, then press the button.'],
    after: (s) => ['Key B is now the primary. Jobs that name no key use it automatically. Key A is **Retiring**: it may keep signing for 24 hours so in-flight jobs finish.', `But look at the verifiers: the bundle is now version ${s.trust} and they hold ${s.trust - 1}, so they still think Key B is merely pending. They would reject its signatures until they refresh.`],
    why: 'Rotation is one click for the operator but two steps for the world: the service switches instantly, verifiers switch when they download the bundle. That is why the next step matters.', real: [['Keys', 'keys'], ['Rotation', 'rotation']] },
  { title: 'The overlap window', actions: ['refreshCI', 'refreshEdge', 'signPinnedA', 'signNewB'], show: ['keys', 'verifiers', 'notices'],
    story: ['Do all four: both verifiers refresh, one job that still names Key A signs a hotfix, and a normal job signs a release.'],
    after: () => ['S2 was signed by the old Key A during the overlap. That is allowed, and in the real app the caller gets a warning telling them to switch.', 'S3 named no key and automatically used Key B. Note the “Old Key A stops signing” notice: it has a deadline and a next step.'],
    why: 'The overlap is what makes rotation safe for running work. Nobody has to stop what they are doing.', real: [['Sign', 'sign'], ['Notices', 'notices']] },
  { title: 'Old signatures still validate', actions: ['advance', 'tryA'], show: ['keys', 'traces'],
    story: ['Fast-forward past the overlap, then try to sign with Key A.'],
    after: (s) => [s.refused ? 'The service refused: a retired key can never sign again, and it never silently falls back to another key.' : '', 'And yet every signature made with Key A is still fine. An old signature does not need the old private key. It needs the old **public** key and the status information that the trust bundle keeps forever. This is **signature validation continuity**.', 'Keeping signing running during the change is the other half: **signing service continuity**.'].filter(Boolean),
    why: 'These are the two kinds of continuity. Signing service continuity: we can keep producing signatures during rotation. Signature validation continuity: old signatures keep validating afterwards.', real: [['Signatures', 'signatures']] },
  { title: 'A key is compromised', actions: ['revokeA', 'refresh2CI', 'refresh2Edge'], show: ['impact-revoke', 'traces', 'verifiers', 'notices'],
    story: ['Bad news: Key A’s seed may have leaked at the cutover. The service shows who would be affected before you confirm. Then revoke, and have the verifiers fetch the revocation.'],
    after: () => ['S1 was signed **before** the compromise began, so it stays trusted. S2 was signed **inside** the compromise window, so a verifier now rejects it, **even though the math is still correct**. S3 used Key B and is untouched.', 'The notice tells you what to do: re-sign S2 with Key B.'],
    why: 'Key validity and signature validity are separate. A routine rotation never invalidates old signatures; a revocation distrusts only the window you name.', real: [['Keys', 'keys'], ['Notices', 'notices']] },
  { title: 'Your turn', actions: [], show: ['notices'], final: true,
    story: ['That is the whole lifecycle: publish early, let verifiers catch up, rotate with an overlap, keep old signatures valid, and handle a compromise by distrusting only the window.', 'Everything you just did here exists in the real app. Go there, repeat it with real keys, and come back to this tab any time.'],
    after: () => [], why: 'If you wonder “is this covered?”, the Questions & answers tab answers every coverage question and says plainly what is not covered.', real: [['Start here', 'start'], ['Keys', 'keys'], ['Rotation', 'rotation'], ['Verifiers', 'consumers'], ['Notices', 'notices'], ['Signatures', 'signatures'], ['Questions & answers', 'questions']] },
];

const bold = (t) => t.split(/(\*\*[^*]+\*\*)/g).map((p, i) => (p.startsWith('**') ? <b key={i}>{p.slice(2, -2)}</b> : p));

export default function Demo({ ctx }) {
  const { go } = ctx;
  const [s, setS] = useState(INIT);
  const [i, setI] = useState(0);
  useEffect(() => { try { localStorage.setItem('demoSeen', '1'); } catch { /* private mode */ } }, []);
  const sc = SCENES[i];
  const complete = sc.actions.every((a) => s.done[a]);
  const after = sc.after(s);

  const panel = (p) => {
    if (p === 'keys') return <div key={p}><h4>Keys</h4><KeysPanel s={s} /></div>;
    if (p === 'verifiers') return <div key={p}><h4>Verifiers</h4><VerifiersPanel s={s} /></div>;
    if (p === 'traces') return <div key={p}><h4>Trace of each signature</h4><TracesPanel s={s} /></div>;
    if (p === 'notices') return <div key={p}><h4>Notices</h4><NoticesPanel s={s} /></div>;
    if (p === 'impact-rotate' && !s.done.rotate && s.keys.some((k) => k.state === 'pending')) return <ImpactPanel key={p} title="Impact preview: what rotating will do" lines={impactRotate(s)} />;
    if (p === 'impact-revoke' && !s.done.revokeA && s.keys.find((k) => k.id === 'A')?.successorAt != null) return <ImpactPanel key={p} title="Impact preview: what revoking Key A will do" lines={impactRevoke(s)} />;
    return null;
  };

  return (
    <Page title="Guided demo" lead="A five-minute walk through the whole key lifecycle. Everything here is a safe simulation in your browser: no real keys, no server needed. You press the buttons, it explains what happened.">
      <div className="demo">
        <nav className="demo-steps" aria-label="Demo steps">
          <ol>{SCENES.map((x, n) => (
            <li key={n}><button className={`dstep ${n === i ? 'on' : ''} ${x.actions.length && x.actions.every((a) => s.done[a]) ? 'done' : ''}`} onClick={() => setI(n)} aria-current={n === i ? 'step' : undefined}><span>{x.actions.length && x.actions.every((a) => s.done[a]) ? '✓' : n + 1}</span>{x.title}</button></li>))}</ol>
          <button className="btn tiny" onClick={() => { setS(INIT); setI(0); }}>Reset demo</button>
        </nav>

        <div className="demo-main">
          <article className="card scene">
            <p className="muted">Step {i + 1} of {SCENES.length}</p>
            <h2>{sc.title}</h2>
            {sc.story.map((p, k) => <p key={k}>{bold(p)}</p>)}

            {sc.actions.length > 0 && (
              <div className="demo-actions">
                {sc.actions.map((a) => {
                  const blocked = ACTIONS[a].why ? ACTIONS[a].why(s) : null;
                  return (
                    <div key={a}>
                      <button className={`btn ${s.done[a] ? '' : 'primary'}`} disabled={s.done[a] || !!blocked} onClick={() => setS(apply(s, a))}>{s.done[a] ? '✓ ' : ''}{ACTIONS[a].label}</button>
                      {blocked && !s.done[a] && <span className="muted"> {blocked}</span>}
                    </div>);
                })}
              </div>
            )}

            {(complete || sc.final) && after.length > 0 && <Notice kind="ok" title="What just happened">{after.map((p, k) => <p key={k}>{bold(p)}</p>)}</Notice>}
            {!complete && sc.actions.length > 0 && <p className="muted">Press the button{sc.actions.length > 1 ? 's' : ''} above to see what happens.</p>}

            <div className="demo-panels">{sc.show.map(panel)}</div>

            <p className="why"><b>Why it matters.</b> {bold(sc.why)}</p>
            <div className="row-actions">
              <span className="muted">{sc.final ? 'Open the real thing:' : 'Do it for real:'}</span>
              {sc.real.map(([l, p]) => <button key={p} className="btn tiny" onClick={() => go(p)}>{l} →</button>)}
            </div>
          </article>

          <div className="demo-nav">
            <button className="btn" disabled={i === 0} onClick={() => setI(i - 1)}>← Back</button>
            {i < SCENES.length - 1
              ? <button className={`btn ${complete ? 'primary' : ''}`} onClick={() => setI(i + 1)}>{complete ? 'Next step →' : 'Skip this step →'}</button>
              : <button className="btn primary" onClick={() => { setS(INIT); setI(0); }}>Replay the demo</button>}
          </div>
        </div>
      </div>
    </Page>
  );
}
