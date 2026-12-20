import { useState } from 'react';
import { Empty, FIELD, Mono, moment, PageHead, Panel, percent, Resource, Select, Severity, Status, TextLink, words } from '../components/ui.js';
import { useLive } from '../lib/live.js';

export default function Vulnerabilities() {
  const list = useLive('/vulnerabilities');
  const [severity, setSeverity] = useState('any');
  const [search, setSearch] = useState('');
  const shown = (list.data ?? []).filter(
    (v) => (severity === 'any' || v.severity === severity) && (!search || `${v.name} ${v.cwe} ${v.endpoint} ${v.file} ${v.application_name}`.toLowerCase().includes(search.toLowerCase())),
  );
  return (
    <>
      <PageHead title="Vulnerabilities">Only weaknesses that were found in the original source and reproduced in an isolated copy are listed here.</PageHead>
      <Panel
        title="Confirmed"
        aside={
          <div className="flex flex-wrap items-center gap-3">
            <input className={`${FIELD} w-52`} type="search" aria-label="Search vulnerabilities" placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Select label="Severity" value={severity} onChange={setSeverity} options={[{ value: 'any', label: 'Any' }, ...['HIGH', 'MEDIUM', 'LOW'].map((s) => ({ value: s, label: words(s) }))]} />
          </div>
        }
        flush
      >
        <Resource of={list} empty="No vulnerability has been confirmed. Suspicious activity that the audit cleared is listed under Honeypot monitoring.">
          {() =>
            shown.length ? (
              <table className="data">
                <thead>
                  <tr>
                    <th>Weakness</th>
                    <th>Severity</th>
                    <th>Category</th>
                    <th>Endpoint</th>
                    <th>Source</th>
                    <th>Confidence</th>
                    <th>Remediation</th>
                    <th>Found</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((v) => (
                    <tr key={v.id}>
                      <td>
                        <TextLink to={`/investigations/${v.investigation_id}`}>{v.name}</TextLink>
                        <span className="block text-dim">{v.application_name}</span>
                      </td>
                      <td>
                        <Severity value={v.severity} />
                      </td>
                      <td>
                        {v.cwe}
                        <span className="block text-dim">{v.owasp}</span>
                      </td>
                      <td>
                        <Mono>{v.endpoint}</Mono>
                      </td>
                      <td>
                        <TextLink to={`/audit?id=${v.investigation_id}`}>
                          <Mono>{`${v.file}:${v.line}`}</Mono>
                        </TextLink>
                      </td>
                      <td className="tabular-nums">{percent(v.confidence)}</td>
                      <td>{v.remediation_id ? <TextLink to={`/remediation?id=${v.remediation_id}`}><Status value={v.remediation_status} /></TextLink> : <Status value={v.remediation_status} />}</td>
                      <td className="whitespace-nowrap">{moment(v.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <Empty>No vulnerability matches these filters.</Empty>
            )
          }
        </Resource>
      </Panel>
    </>
  );
}
