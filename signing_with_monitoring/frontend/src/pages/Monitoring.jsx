import { Page, Notice, Mono } from '../components.jsx';

const host = typeof location !== 'undefined' ? location.hostname : 'localhost';
const link = (port, path = '') => `${location.protocol}//${host}:${port}${path}`;

const LINKS = [
  ['Grafana', 8493, '', 'Dashboards: Security & Compliance, Service health, Monitoring stack. Start here.'],
  ['Prometheus', 8490, '/alerts', 'Short-term metrics (6 h), alert rules and their state.'],
  ['Thanos Query', 8491, '', 'One query endpoint over fresh + long-term history (object storage).'],
  ['Alertmanager', 8492, '', 'Firing alerts, silences, routing.'],
  ['MinIO console', 8494, '', 'Object store that keeps Thanos blocks (demo login: minioadmin / minioadmin).'],
  ['Raw signer metrics', 8484, '/metrics', 'What Prometheus scrapes from the signer.'],
];

const WATCH = [
  ['Audit integrity', 'Hash chain re-verified from genesis every minute; log advances with every signature.', 'Tamper-evidence'],
  ['Key custody & lifecycle', 'Keys by state, primary exists, primary age vs policy, rotation running/halted, revocations, unwrap failures.', 'Key management'],
  ['Crypto policy', 'Rejections by reason (weak hash, revoked key…), mode/hash mix, self-verification failures.', 'Policy enforcement'],
  ['Trust distribution', 'Trust-bundle version, continuity, pinned root, validity, signing key allowed by bundle.', 'Verifier safety'],
  ['End-to-end canary', 'Every 15 s: sign → service verify → offline verify → trust bundle checks.', 'It really works'],
  ['Availability', 'Error ratio & latency (SLO 99.9%), database, proxy, runtime.', 'Uptime'],
  ['The monitors themselves', 'Prometheus, Thanos sidecar/store/compactor/query, MinIO, Alertmanager, and an always-firing Watchdog.', 'Who watches the watchers'],
];

export default function Monitoring() {
  return (
    <Page title="Monitoring" lead="Everything that is measured, where to look at it, and what pages someone. The full list of parameters, with the security/compliance reason for each, is in the README (§15).">
      <Notice kind="info">These links assume the default ports from <Mono>.env</Mono>. Start everything with <Mono>./up</Mono> (monitoring is on by default; <Mono>./up core</Mono> skips it). <Mono>./mldsa alerts</Mono> lists firing alerts in the terminal.</Notice>
      <div className="grid2">
        {LINKS.map(([n, p, path, d]) => (
          <a key={n} className="card linkcard" href={link(p, path)} target="_blank" rel="noreferrer"><h3>{n} ↗</h3><p>{d}</p><span className="muted">:{p}</span></a>
        ))}
      </div>
      <h2>What is being watched</h2>
      <div className="table-wrap"><table>
        <thead><tr><th>Area</th><th>Signals</th><th>Answers</th></tr></thead>
        <tbody>{WATCH.map(([a, s, q]) => <tr key={a}><td><b>{a}</b></td><td>{s}</td><td>{q}</td></tr>)}</tbody>
      </table></div>
      <h2>How the monitors fit together</h2>
      <pre className="pem">{`signer (:9100 /metrics) ┐
sigprobe canary (:9101)  │
postgres-exporter        ├──►  Prometheus (6 h, rules, alerts) ──► Alertmanager ──► receiver
nginx-exporter           │          │  2-hour blocks
minio, thanos-*, grafana ┘          ▼
                             Thanos sidecar ──► MinIO (object store) ◄── Thanos store, compactor
                                                                              ▲
                             Grafana ◄── Thanos Query (fresh + historical) ───┘`}</pre>
    </Page>
  );
}
