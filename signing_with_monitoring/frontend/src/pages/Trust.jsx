import { api, download, downloadBytes, fromB64, fmtTime } from '../lib.js';
import { Page, Notice, Mono, Copy, StateBadge, Badge, useAsync } from '../components.jsx';
import { StateMachine, StateTable, Simulator } from './TrustViz.jsx';

const S = { pending: 'KEY_STATE_PENDING', active: 'KEY_STATE_ACTIVE', retiring: 'KEY_STATE_RETIRING', retired: 'KEY_STATE_RETIRED', revoked: 'KEY_STATE_REVOKED' };

export default function Trust() {
  const t = useAsync(() => api('/v1/trust-bundle'), []);
  const d = t.data;
  const doc = d ? JSON.parse(d.bundleJson) : null;
  return (
    <Page title="Trust bundle" lead="One signed file that tells every verifier which keys exist, which one is primary, and which to distrust. Publish it where your verifiers (CI, services, devices) can fetch it."
      actions={<button className="btn" onClick={t.reload}>Refresh</button>}>
      {t.error && <Notice kind="bad">{t.error.message}</Notice>}
      {d && doc && (
        <>
          <div className="card">
            <dl className="kv">
              <dt>File</dt><dd><Mono>{d.fileName}</Mono> + detached <Mono>{d.fileName}.sig</Mono></dd>
              <dt>Trust version</dt><dd><b>{d.trustVersion}</b> <span className="muted">— increases on every key change; verifiers must never accept a lower one (rollback protection)</span></dd>
              <dt>Environment</dt><dd>{doc.environment}</dd>
              <dt>Primary key</dt><dd>{doc.primary_key_id ? <Mono>{doc.primary_key_id}</Mono> : <Badge kind="bad">none — promote a pending key</Badge>}</dd>
              <dt>Valid until</dt><dd>{fmtTime(doc.expires_at)} <span className="muted">— verifiers fail closed after this; re-fetch regularly</span></dd>
              <dt>Required context</dt><dd><Mono>{doc.defaults.context}</Mono></dd>
              <dt>Allowed pre-hash</dt><dd>{doc.defaults.allowed_prehash.join(', ')}</dd>
            </dl>
            <div className="row-actions">
              <button className="btn primary" onClick={() => download(d.fileName, d.bundleJson)}>Download {d.fileName}</button>
              <button className="btn" onClick={() => downloadBytes(d.fileName + '.sig', fromB64(d.signature))}>Download .sig</button>
              <button className="btn" onClick={() => download('trust-root.pub.pem', d.rootPublicKeyPem, 'application/x-pem-file')}>Download trust-root.pub.pem</button>
            </div>
          </div>

          <Notice kind="warn" title="Pin the trust root out-of-band">
            The file is signed by a separate trust-root key, <b>never</b> by a key listed inside it. Verifiers must pin this fingerprint when they are provisioned (not fetch it next to the file):<br />
            <Mono>{d.rootFingerprintSha256}</Mono> <Copy text={d.rootFingerprintSha256} /><br />
            Demo note: this root lives in Postgres like the other keys. In production, keep it offline or in an HSM and sign the file manually or with a threshold.
          </Notice>

          <h2>Keys in this document</h2>
          <div className="table-wrap"><table>
            <thead><tr><th>Key</th><th>State</th><th>Signing window</th><th>Notes</th></tr></thead>
            <tbody>{doc.keys.map((k) => (
              <tr key={k.key_id}>
                <td><Mono>{k.key_id}</Mono>{k.key_id === doc.primary_key_id && <> <Badge kind="primary">★ Primary</Badge></>}<br /><span className="muted">{k.algorithm}</span></td>
                <td><StateBadge state={S[k.state]} /><br /><span className="muted">signing {k.signing_enabled ? 'enabled' : 'disabled'}</span></td>
                <td className="win">{k.signing_not_before ? fmtTime(k.signing_not_before) : '—'} → {k.signing_not_after ? fmtTime(k.signing_not_after) : 'open'}</td>
                <td className="win">{k.comment}{k.compromise_window_start ? ` Compromise from ${fmtTime(k.compromise_window_start)}.` : ''}</td>
              </tr>))}</tbody>
          </table></div>

          <h2>The state machine — see it</h2>
          <p>The bundle is the system's <b>memory</b>. Nothing “runs” the lifecycle inside a verifier: it re-reads this document for every signature and applies fixed rules to the fields. The boxes below are your <i>live</i> bundle (hover a box for its keys).</p>
          <div className="card"><StateMachine doc={doc} /></div>
          <StateTable />
          <div className="rules3">
            <div><b>1 · A new trust_version changes the plan.</b> Rotate, retire and revoke are actions; each bumps the version. The clock never edits the document — it only decides whether a given signature time falls inside the published windows.</div>
            <div><b>2 · Signing and verifying are separate gates.</b> <Mono>signing_not_after</Mono> stops <i>new</i> signatures. Only <Mono>verify_not_after</Mono> stops <i>old</i> ones from verifying (null = never).</div>
            <div><b>3 · State is additive.</b> Retiring keys keep verifying, pending keys are published ahead, revoked keys stay as tombstones. Deleting an entry breaks continuity.</div>
          </div>
          <h2>Try it: how a verifier decides</h2>
          <p>Pick a key and a time. Every gate lights up in the order a verifier checks it, and the first failure is outlined.</p>
          <Simulator doc={doc} />

          <h2>What verifiers do with it</h2>
          <ol className="why">
            <li>Verify <Mono>{d.fileName}.sig</Mono> against the <b>pinned</b> trust root. Reject on mismatch.</li>
            <li>Reject a <Mono>trust_version</Mono> lower than the last one accepted, and reject after <Mono>expires_at</Mono>.</li>
            <li>Find the key by the <Mono>keyId</Mono> in the signature bundle. Unknown: re-fetch once, then reject.</li>
            <li>Accept only if the signing time is inside the key's window, the pre-hash is allowed and the context matches. Revoked keys: only signatures before the compromise window.</li>
          </ol>
          <p className="muted">All of this is one command: <Mono>./mldsa cli verify --bundle sig.json --file f --trust {d.fileName} --root trust-root.pub.pem</Mono></p>
          <details><summary>Raw document</summary><pre className="pem">{d.bundleJson}</pre></details>
        </>
      )}
    </Page>
  );
}
