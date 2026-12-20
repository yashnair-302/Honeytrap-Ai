import { Ranking } from '../components/charts.js';
import { Button, Empty, Figures, FIELD, LinkButton, Loading, moment, Note, PageHead, Panel, percent, Problem, Status, words } from '../components/ui.js';
import { useAction, useLive } from '../lib/live.js';
import { useChosen } from './Audit.js';

function Recommendations({ items }) {
  const { run, busy, error } = useAction();
  return (
    <Panel title="Recommendations" aside={<span className="text-dim">Nothing changes without your approval</span>} flush>
      {error && (
        <div className="p-5">
          <Problem>{error}</Problem>
        </div>
      )}
      {items.length ? (
        <ul>
          {items.map((r) => (
            <li key={r.id} className="flex flex-wrap items-start justify-between gap-x-8 gap-y-3 border-b border-line px-5 py-4 last:border-b-0">
              <div className="max-w-[80ch] min-w-0 flex-1 basis-96">
                <p className="text-[0.8125rem] text-dim">{r.area}</p>
                <h3 className="font-semibold">{r.title}</h3>
                <p className="mt-1">{r.reason}</p>
                <p className="mt-1 text-[0.8125rem] text-dim">Based on {r.evidence}.</p>
              </div>
              {r.status === 'PENDING' ? (
                <div className="flex gap-2">
                  <Button kind="primary" disabled={busy !== null} onClick={() => void run(`/evolution/recommendations/${r.id}/approve`)}>
                    {r.change ? 'Use in the next decoy' : 'Noted'}
                  </Button>
                  <Button disabled={busy !== null} onClick={() => void run(`/evolution/recommendations/${r.id}/reject`)}>
                    Dismiss
                  </Button>
                </div>
              ) : (
                <Status value={r.status} />
              )}
            </li>
          ))}
        </ul>
      ) : (
        <Empty>No recommendation right now.</Empty>
      )}
    </Panel>
  );
}

export default function Evolution() {
  const { data: applications, loading } = useLive('/applications');
  const { data: reports } = useLive('/evolution/reports');
  const { data: recommendations } = useLive('/evolution/recommendations');
  const [chosen, choose] = useChosen(applications);
  const { run, busy, error } = useAction();
  const application = applications?.find((a) => a.id === chosen);
  const report = reports?.find((r) => r.application_id === chosen);
  const m = report?.metrics;
  return (
    <>
      <PageHead
        title="Evolution and learning"
        actions={
          applications?.length > 0 && (
            <>
              <select className={FIELD} aria-label="Application" value={chosen} onChange={(e) => choose(e.target.value)}>
                {applications.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
              <Button busy={busy !== null} onClick={() => void run('/evolution/analyze', { application_id: chosen })}>
                Measure again
              </Button>
            </>
          )
        }
      >
        How visitors used the decoy, and which bait to try next. It can change only synthetic records and alert thresholds.
      </PageHead>
      {error && <Problem>{error}</Problem>}
      {!applications && loading && <Loading />}
      {applications && !report && (
        <Panel>
          <Empty action={!applications.length && <LinkButton to="/applications">Applications</LinkButton>}>Nothing has been measured yet. A report is written after each complete run.</Empty>
        </Panel>
      )}
      {m && (
        <>
          {m.simulatedShare > 0 && <Note>{percent(m.simulatedShare)} of these requests came from the built-in attack simulator, so the numbers show how the method works rather than how real attackers behave.</Note>}
          <Figures
            items={[
              { label: 'Requests', value: m.events },
              { label: 'Visitors', value: m.visitors, note: m.attackers === undefined ? undefined : `${m.attackers} judged attackers, ${m.customers} customers` },
              { label: 'Meaningful interactions', value: percent(m.meaningfulInteractionRate), note: 'Suspicious share of all requests' },
              { label: 'Detection precision', value: percent(m.detectionPrecision), note: `Of ${m.auditedSuspicions} audited` },
              { label: 'False positives', value: percent(m.falsePositiveRate), note: 'Cleared by the audit' },
              { label: 'Fingerprinting signs', value: m.fingerprintingIndicators },
            ]}
          />
          <Recommendations items={recommendations?.filter((r) => r.application_id === chosen) ?? []} />
          <Panel title="Deception strategies" aside={<span className="text-dim">In use for the next decoy: {words((application?.strategy?.key ?? 'balanced').replaceAll('-', '_'))}</span>} flush>
            <table className="data">
              <thead>
                <tr>
                  <th>Strategy</th>
                  <th>Decoys tried</th>
                  <th>Average reward</th>
                  <th>Priority</th>
                </tr>
              </thead>
              <tbody>
                {report.strategies.map((s) => (
                  <tr key={s.key}>
                    <td>
                      <span className="font-medium">{s.title}</span>
                      <span className="block text-dim">{s.purpose}</span>
                    </td>
                    <td className="tabular-nums">{s.trials}</td>
                    <td className="tabular-nums">{s.averageReward ?? <span className="text-dim">Not tried</span>}</td>
                    <td className="tabular-nums">{s.score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="border-t border-line px-5 py-3 text-[0.8125rem] text-dim">
              Reward is between 0 and 1: how many visitors reached for another account’s record, and how far they went. Priority adds a bonus for strategies that have hardly been tried (UCB1).
            </p>
          </Panel>
          <div className="grid items-start gap-6 xl:grid-cols-2">
            <Panel title="Techniques seen">
              {Object.keys(m.techniques).length ? <Ranking unit="times" items={Object.entries(m.techniques).map(([label, value]) => ({ label, value }))} /> : <Empty>None yet.</Empty>}
            </Panel>
            <Panel title="Use of each decoy route">
              <Ranking unit="requests" items={m.routeEngagement.map((r) => ({ label: r.route, value: r.requests }))} />
            </Panel>
          </div>
          <p className="text-dim">Measured {moment(report.created_at)}.</p>
        </>
      )}
    </>
  );
}
