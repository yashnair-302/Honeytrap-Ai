import { GitBranch, Play } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { ActivityChart, Ranking } from '../components/charts.js';
import { AGENT_NAMES, Phases } from '../components/Timeline.js';
import { Button, clock, Empty, Figures, LinkButton, PageHead, Panel, Problem, Status, TextLink, words } from '../components/ui.js';
import { useAction, useLive } from '../lib/live.js';

export function LaunchDemo({ kind = 'primary' }) {
  const navigate = useNavigate();
  const { run, busy, error } = useAction();
  const launch = async () => {
    const application = await run('/applications/demo');
    if (application) navigate(`/applications/${application.id}`);
  };
  return (
    <>
      <Button kind={kind} busy={busy !== null} onClick={() => void launch()}>
        <Play size={15} aria-hidden />
        Launch Demo Sample Website
      </Button>
      {error && <Problem>{error}</Problem>}
    </>
  );
}

function Agents() {
  const { data } = useLive('/dashboard/agents');
  if (!data) return null;
  return (
    <ul className="grid gap-px bg-line">
      {data.map((a) => (
        <li key={a.id} className="flex items-center justify-between gap-3 bg-panel px-5 py-2.5">
          <span className="min-w-0">
            {a.name}
            <span className="block truncate text-[0.8125rem] text-dim">{a.current_task ?? a.last_execution?.output_summary ?? 'Has not run yet'}</span>
          </span>
          <Status value={a.status} />
        </li>
      ))}
    </ul>
  );
}

export default function Overview() {
  const { data, error } = useLive('/dashboard/overview');
  const { data: metrics } = useLive('/dashboard/security-metrics');
  const { data: workflows } = useLive('/workflows');
  const latest = workflows?.[0];
  const { data: workflow } = useLive(latest ? `/workflows/${latest.id}` : null);
  if (error) return <Problem>{error}</Problem>;

  return (
    <>
      <PageHead
        title="Security overview"
        actions={
          <>
            <LinkButton to="/applications?connect">
              <GitBranch size={15} aria-hidden />
              Connect GitHub repository
            </LinkButton>
            <LaunchDemo />
          </>
        }
      >
        Choose an application. HONEYTRAP AI reads its source, builds a decoy, watches who attacks it, and proves whether the original has the same weakness.
      </PageHead>

      <Panel title={latest ? `Latest run: ${latest.application_name}` : 'How a run works'} aside={latest && <Status value={latest.status} />}>
        <Phases workflow={workflow} />
        {workflow && (
          <p className="mt-5 border-t border-line pt-4 text-dim">
            {workflow.summary ?? workflow.timeline.at(-1)?.message}{' '}
            <TextLink to={workflow.investigation_id ? `/investigations/${workflow.investigation_id}` : `/applications/${workflow.application_id}`}>See the details</TextLink>
          </p>
        )}
      </Panel>

      {data && (
        <Figures
          items={[
            { label: 'Protected applications', value: data.protected_applications, to: '/applications' },
            { label: 'Connected repositories', value: data.connected_repositories, to: '/applications' },
            { label: 'Demo applications', value: data.demo_applications, to: '/applications' },
            { label: 'Digital twins', value: data.digital_twins, to: '/twins' },
            { label: 'Active honeypots', value: data.active_honeypots, to: '/twins' },
            { label: 'Honeypot events', value: data.events, to: '/monitoring' },
            { label: 'Suspicious activities', value: data.suspicious, to: '/monitoring' },
            { label: 'Investigations', value: data.investigations, to: '/monitoring' },
            { label: 'Confirmed vulnerabilities', value: data.confirmed, to: '/vulnerabilities' },
            { label: 'Patches generated', value: data.patches, to: '/remediation' },
            { label: 'Verifications passed', value: data.verifications.passed, note: data.verifications.other ? `${data.verifications.other} not passed` : null, to: '/verification' },
            { label: 'Pull requests', value: data.pull_requests, to: '/remediation' },
          ]}
        />
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <Panel title="Requests to decoys">
          {metrics?.timeline.length ? <ActivityChart data={metrics.timeline} /> : <Empty>No requests yet. They appear here as soon as a decoy is live and someone visits it.</Empty>}
        </Panel>
        <Panel title="Suspicious activity by type">
          {metrics?.types.length ? <Ranking unit="events" items={metrics.types.map((t) => ({ label: t.type, value: t.count }))} /> : <Empty>Nothing suspicious so far.</Empty>}
        </Panel>
      </div>

      <div className="grid gap-6 xl:grid-cols-2">
        <Panel title="Agent health" aside={<TextLink to="/agents">All agents</TextLink>} flush>
          <Agents />
        </Panel>
        <Panel title="Audit trail" flush>
          {data?.activity.length ? (
            <ul className="max-h-[31rem] overflow-y-auto px-5 py-2">
              {data.activity.map((a) => (
                <li key={a.id} className="grid grid-cols-[4.2rem_minmax(0,1fr)] gap-3 py-1.5">
                  <span className="text-dim tabular-nums">{clock(a.created_at)}</span>
                  <span className="min-w-0 break-words">
                    {words(a.action)} <span className="text-dim">by {AGENT_NAMES[a.actor] ?? a.actor}</span>
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>Every action by a person or an agent is recorded here.</Empty>
          )}
        </Panel>
      </div>
    </>
  );
}
