import { useParams } from 'react-router-dom';
import { References, Suite, VulnerableCode } from '../components/findings.js';
import Timeline, { Phases } from '../components/Timeline.js';
import { Empty, Facts, LinkButton, Mono, Note, PageHead, Panel, percent, Resource, Severity, Status, words } from '../components/ui.js';
import { useLive } from '../lib/live.js';
import { Judged } from './Monitoring.js';

const nameOf = (category) => (category === category.toUpperCase() ? words(category) : category);

export default function Investigation() {
  const { id } = useParams();
  const investigation = useLive(`/investigations/${id}`);
  const { data: workflow } = useLive(investigation.data?.workflow_id ? `/workflows/${investigation.data.workflow_id}` : null);
  return (
    <Resource of={investigation} empty={<Empty action={<LinkButton to="/monitoring">All investigations</LinkButton>}>This investigation no longer exists.</Empty>}>
      {(i) => (
        <>
          <PageHead
            title={`${nameOf(i.category)}${i.endpoint ? ` on ${i.endpoint}` : ''}`}
            actions={i.remediation && <LinkButton kind="primary" to={`/remediation?id=${i.remediation.id}`}>Review the patch</LinkButton>}
          >
            {i.application_name}. Something suspicious on the decoy is a reason to look, not proof. The audit below decides.
          </PageHead>
          {workflow && (
            <Panel title="Progress" aside={<Status value={workflow.status} />}>
              <Phases workflow={workflow} />
              {workflow.summary && <p className="mt-5 max-w-[85ch] border-t border-line pt-4">{workflow.summary}</p>}
              {workflow.execution && (
                <p className="mt-3 text-dim">
                  Ran on AWS Step Functions: <Mono>{workflow.execution}</Mono>
                </p>
              )}
            </Panel>
          )}
          <div className="grid items-start gap-6 xl:grid-cols-2">
            <Panel title="What the Detective saw" aside={i.hypothesis && <span className="text-dim">Confidence {percent(i.hypothesis.confidence)}</span>}>
              {i.hypothesis ? (
                <div className="grid gap-4">
                  <p>{i.hypothesis.explanation}</p>
                  <ul className="grid list-disc gap-1 pl-5 text-dim">
                    {i.hypothesis.evidence.map((e, n) => (
                      <li key={n}>{e.detail}</li>
                    ))}
                  </ul>
                  {i.hypothesis.visitor && (
                    <p>
                      <Judged value={i.hypothesis.visitor.verdict} /> <span className="text-dim">{i.hypothesis.visitor.reasons.slice(0, 3).join('. ') || 'Too little was seen of this visitor to judge them.'}</span>
                    </p>
                  )}
                  {i.events[0] && (
                    <Facts
                      items={[
                        ['First request', <Mono key="r">{`${i.events[0].method} ${i.events[0].path}`}</Mono>],
                        ['Synthetic account', i.events[0].actor],
                        ['Owner of the record', i.events[0].expected_owner],
                        ['Severity', <Severity key="s" value={i.hypothesis.severity} />],
                        ['Events', i.event_ids.length],
                      ]}
                    />
                  )}
                </div>
              ) : (
                <Empty>The Detective is working.</Empty>
              )}
            </Panel>
            <Panel title="What the Auditor found in the source" aside={i.audit && <Status value={i.audit.status} />}>
              {i.audit ? (
                <div className="grid gap-4">
                  <p>{i.audit.root_cause}</p>
                  <Facts
                    items={[
                      ['Weakness', `${i.audit.name} (${i.audit.cwe})`],
                      ['Category', i.audit.owasp],
                      i.audit.status === 'CONFIRMED' && ['Severity', <Severity key="s" value={i.audit.severity} />],
                      ['Confidence', percent(i.audit.confidence)],
                      ['Recommended fix', i.audit.recommended_fix],
                    ]}
                  />
                </div>
              ) : i.status === 'RECORDED' ? (
                <Note>No audit was needed. This activity does not point to a weakness the audit can test, so it is kept for trend analysis only.</Note>
              ) : (
                <Empty>The audit has not finished.</Empty>
              )}
            </Panel>
          </div>
          {i.audit && (
            <div className="grid items-start gap-6 xl:grid-cols-2">
              <Panel title="The code behind it">
                <VulnerableCode audit={i.audit} />
              </Panel>
              <Panel title="Attack on an isolated copy">
                {i.audit.test_evidence.length ? (
                  <Suite
                    title="Reproduction"
                    note="The test named EXPLOIT passes only if the attack works."
                    suite={{ passed: i.audit.test_evidence.filter((t) => t.passed).length, total: i.audit.test_evidence.length, tests: i.audit.test_evidence }}
                  />
                ) : (
                  <Note>{i.audit.facts.problem ?? 'No test was run.'}</Note>
                )}
              </Panel>
            </div>
          )}
          {i.intelligence && (
            <Panel title="What published guidance says" aside={<span className="text-dim">{i.intelligence.method}</span>}>
              <p className="mb-5 max-w-[75ch]">{i.intelligence.application}</p>
              <References items={i.intelligence.references} />
            </Panel>
          )}
          {workflow && (
            <Panel title="Workflow timeline" flush>
              <Timeline steps={workflow.timeline} />
            </Panel>
          )}
        </>
      )}
    </Resource>
  );
}
