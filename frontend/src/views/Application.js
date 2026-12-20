import { ExternalLink } from 'lucide-react';
import { useNavigate, useParams } from 'react-router-dom';
import Timeline, { Phases } from '../components/Timeline.js';
import { Button, Empty, Facts, LinkButton, Loading, moment, Mono, Note, PageHead, Panel, percent, plural, Problem, Resource, Severity, Status, Tabs, Tag, words } from '../components/ui.js';
import { remove } from '../lib/api.js';
import { useAction, useLive } from '../lib/live.js';

/** The sample website itself: start it, look around, sign in as either account. */
function Sample() {
  const { data } = useLive('/sample');
  const { run, busy, error } = useAction();
  if (!data) return null;
  return (
    <Panel
      title="Sample website"
      aside={
        <div className="flex flex-wrap items-center gap-2">
          <Status value={data.running ? 'CONNECTED' : 'STOPPED'} tone={data.running ? 'good' : 'dim'} />
          {data.running && (
            <LinkButton href={data.url} target="_blank" rel="noreferrer">
              <ExternalLink size={15} aria-hidden />
              Open {data.name}
            </LinkButton>
          )}
          <Button busy={busy === '/sample/start' || busy === '/sample/stop'} onClick={() => void run(data.running ? '/sample/stop' : '/sample/start')}>
            {data.running ? 'Stop' : 'Launch'}
          </Button>
          <Button busy={busy === '/sample/reset'} onClick={() => void run('/sample/reset').then((a) => a && window.location.assign(`/applications/${a.id}`))}>
            Reset demo
          </Button>
        </div>
      }
      flush
    >
      {(error || data.error) && (
        <div className="p-5">
          <Problem>{error ?? data.error}</Problem>
        </div>
      )}
      <table className="data">
        <thead>
          <tr>
            <th>Account</th>
            <th>Email</th>
            <th>Password</th>
            <th>Owns</th>
          </tr>
        </thead>
        <tbody>
          {data.accounts.map((a) => (
            <tr key={a.userId}>
              <td>{a.label}</td>
              <td>
                <Mono>{a.email}</Mono>
              </td>
              <td>
                <Mono>{a.password}</Mono>
              </td>
              <td>
                <Mono>{Object.values(a.resources).join(', ')}</Mono>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="border-t border-line px-5 py-3 text-dim">
        To see the weakness yourself, sign in as User A, then open <Mono>/orders/{data.accounts[1].resources.orders}</Mono>, which belongs to User B. {data.note}.
      </p>
    </Panel>
  );
}

const STEPS = [
  ['Analyse source', 'Reads routes, pages, data models and access rules'],
  ['Generate twin', 'Writes the decoy with synthetic records'],
  ['Validate', 'Starts it in isolation and runs every check'],
  ['Deploy', 'Puts it in front of visitors and watches'],
  ['Attack the decoy', 'One account requests the other account’s record'],
];

/** The five steps as buttons. Only the next possible one stands out. */
function Controls({ application, workflow }) {
  const { run, busy, error } = useAction();
  const { twin } = application;
  const fresh = workflow?.state === 'APPLICATION_BLUEPRINT_CREATED';
  const reached = { GENERATING: 1, GENERATED: 2, VALIDATING: 2, VALIDATED: 3, DEPLOYING: 3, STOPPED: 3, LIVE: 4 };
  const next = application.analysis_status !== 'ANALYZED' ? 0 : fresh ? 1 : (reached[twin?.status] ?? 0);
  const actions = [
    [`/applications/${application.id}/analyze`],
    ['/twins/generate', { application_id: application.id }],
    [`/twins/${twin?.id}/validate`],
    [`/twins/${twin?.id}/deploy`],
    [`/twins/${twin?.id}/attack`, { scenario: 'idor' }],
  ];
  const blocked = application.generatable === false;
  const working = application.busy || busy !== null;
  return (
    <Panel
      title="Run the agents"
      aside={
        !blocked && (
          <Button kind="primary" busy={working} onClick={() => void run(`/applications/${application.id}/run`)}>
            {working ? 'Agents are working' : 'Run the complete demo'}
          </Button>
        )
      }
    >
      <div className="grid gap-5">
        {error && <Problem>{error}</Problem>}
        <Phases workflow={workflow} />
        <p className="text-dim">Or take one step at a time:</p>
        <ol className="grid gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-2 xl:grid-cols-5">
          {STEPS.map(([name, about], i) => (
            <li key={name} className="flex flex-col gap-3 bg-panel p-4">
              <div className="flex-1">
                <p className="font-medium">{name}</p>
                <p className="text-[0.8125rem] text-dim">{about}</p>
              </div>
              <Button kind={i === next && !working ? 'primary' : 'quiet'} busy={busy === actions[i][0]} disabled={working || i > next || (blocked && i > 0)} onClick={() => void run(...actions[i])}>
                {i < next && i !== 0 ? 'Done' : name}
              </Button>
            </li>
          ))}
        </ol>
      </div>
    </Panel>
  );
}

const Cell = ({ children }) => children ?? <span className="text-dim">None</span>;

function Blueprint({ blueprint }) {
  const { content: b } = blueprint;
  return (
    <Panel title="Application blueprint" aside={<span className="text-dim">Confidence {percent(blueprint.confidence)}</span>} flush>
      <Tabs tabs={['Summary', 'API', 'Pages', 'Data', 'Workflows', 'Dependencies', 'Evidence', 'Unsupported']}>
        {(tab) => (
          <div className={tab === 'Summary' ? 'p-5' : 'max-h-[34rem] overflow-auto'}>
            {tab === 'Summary' && (
              <div className="grid gap-8 lg:grid-cols-2">
                {b.description && <p className="max-w-[80ch] lg:col-span-2">{b.description}</p>}
                <Facts
                  items={[
                    ['Application', b.application],
                    ['Backend', b.framework.backend],
                    ['Frontend', b.pages.length || b.decoyMode === 'live' ? b.framework.frontend : null],
                    ['Database', b.framework.database],
                    ['Languages', Object.keys(b.languages).join(', ')],
                    ['Source read', `${plural(b.source.files, 'file')}, ${Math.round(b.source.bytes / 1024)} KB`],
                    ['Configuration', b.configuration.join(', ') || null],
                  ]}
                />
                <Facts
                  items={[
                    ['Sign-in', b.authentication?.mechanism],
                    ['Account', b.authentication && <Mono>{`${b.authentication.principal} (${b.authentication.principalTable})`}</Mono>],
                    ['Roles', b.roles.join(', ') || null],
                    ['Sensitive endpoints', b.securitySensitiveEndpoints.length],
                    ['Outside services', b.integrations.map((i) => i.service).join(', ') || null],
                    ['Decoy possible', b.generatable ? 'Yes' : b.missing.join('. ')],
                    ['Isolated tests possible', b.testable ? 'Yes' : 'No: honeytrap.json with two test accounts is missing'],
                  ]}
                />
              </div>
            )}
            {tab === 'API' && (
              <table className="data">
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>Handler</th>
                    <th>Sign-in</th>
                    <th>Data</th>
                    <th>Expected access rule</th>
                  </tr>
                </thead>
                <tbody>
                  {b.endpoints.map((e) => (
                    <tr key={e.id}>
                      <td>
                        <Mono>{e.id}</Mono>
                        {e.sensitive && (
                          <div className="mt-1">
                            <Tag tone="honey">Sensitive</Tag>
                          </div>
                        )}
                      </td>
                      <td>
                        {e.handler}
                        <div className="text-dim">
                          <Mono>{`${e.file}:${e.line}`}</Mono>
                        </div>
                      </td>
                      <td>{e.requiredRole ? `${words(e.requiredRole)} only` : e.authenticationRequired ? 'Required' : 'Public'}</td>
                      <td>
                        <Cell>{e.resource}</Cell>
                      </td>
                      <td>
                        <Cell>{e.authorizationRequirement}</Cell>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'Pages' && (
              <table className="data">
                <thead>
                  <tr>
                    <th>Address</th>
                    <th>Component</th>
                    <th>Access</th>
                    <th>Forms</th>
                    <th>API calls</th>
                  </tr>
                </thead>
                <tbody>
                  {b.pages.map((p) => (
                    <tr key={p.path}>
                      <td>
                        <Mono>{p.path}</Mono>
                      </td>
                      <td>{p.component}</td>
                      <td>{p.authenticationRequired ? 'Signed in' : 'Public'}</td>
                      <td>{p.forms.map((f) => f.fields.map((x) => x.name).join(', ')).join('; ') || <span className="text-dim">None</span>}</td>
                      <td>
                        <Mono>{p.apiCalls.map((c) => `${c.method} ${c.path}`).join(', ')}</Mono>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'Data' && (
              <table className="data">
                <thead>
                  <tr>
                    <th>Entity</th>
                    <th>Columns</th>
                    <th>Owner</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {b.models.map((m) => (
                    <tr key={m.table}>
                      <td className="font-medium">{m.entity}</td>
                      <td>{m.columns.map((c) => `${c.name}${c.primaryKey ? ' (key)' : ''}${c.sensitive ? ' (secret)' : ''}`).join(', ')}</td>
                      <td>{m.owner ? `${m.owner.column}, from ${m.owner.references}` : <span className="text-dim">None</span>}</td>
                      <td>
                        <Mono>{m.source}</Mono>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'Workflows' && (
              <ul className="grid gap-3 p-5">
                {b.workflows.map((w) => (
                  <li key={w.name + w.steps.join()}>
                    <p className="font-medium">{w.name}</p>
                    <p className="text-dim">{w.steps.join(', then ')}</p>
                  </li>
                ))}
              </ul>
            )}
            {tab === 'Dependencies' && (
              <table className="data">
                <thead>
                  <tr>
                    <th>Package</th>
                    <th>Version</th>
                    <th>Used for</th>
                    <th>Declared in</th>
                  </tr>
                </thead>
                <tbody>
                  {b.packages.map((p) => (
                    <tr key={p.file + p.name}>
                      <td>{p.name}</td>
                      <td>
                        <Mono>{p.version}</Mono>
                      </td>
                      <td>{p.development ? 'Development' : 'Running the application'}</td>
                      <td>
                        <Mono>{p.file}</Mono>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'Evidence' && (
              <table className="data">
                <thead>
                  <tr>
                    <th>Finding</th>
                    <th>Basis</th>
                    <th>Source</th>
                  </tr>
                </thead>
                <tbody>
                  {b.findings.map((f) => (
                    <tr key={f.statement}>
                      <td>{f.statement}</td>
                      <td>{f.basis === 'source' ? 'Read in the source' : 'Inferred'}</td>
                      <td>
                        <Mono>{f.source}</Mono>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === 'Unsupported' &&
              (b.unsupported.length ? (
                <ul className="grid gap-3 p-5">
                  {b.unsupported.map((u, i) => (
                    <li key={i}>
                      <p className="font-medium">{u.feature}</p>
                      <p className="text-dim">
                        {u.detail} <Mono>{`${u.file}:${u.line}`}</Mono>
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <Empty>Everything that was read could be understood.</Empty>
              ))}
          </div>
        )}
      </Tabs>
    </Panel>
  );
}

export default function Application() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data: application, error, loading } = useLive(`/applications/${id}`);
  const blueprint = useLive(`/applications/${id}/blueprint`);
  const { data: workflows } = useLive('/workflows');
  const mine = workflows?.find((w) => w.application_id === id);
  const { data: workflow } = useLive(mine ? `/workflows/${mine.id}` : null);
  const { run, busy, error: failure } = useAction();
  if (error) return <Problem>{error}</Problem>;
  if (!application) return loading ? <Loading lines={5} /> : <Empty action={<LinkButton to="/applications">All applications</LinkButton>}>This application no longer exists.</Empty>;

  const demo = application.mode === 'DEMO';
  const investigation = workflow?.investigation_id;
  return (
    <>
      <PageHead
        title={application.name}
        actions={
          <>
            {application.twin?.status === 'LIVE' && (
              <LinkButton href={application.twin.url} target="_blank" rel="noreferrer">
                <ExternalLink size={15} aria-hidden />
                Open decoy
              </LinkButton>
            )}
            {!demo && (
              <Button busy={busy === 'remove'} onClick={() => void run('remove', () => remove(`/applications/${id}`)).then((ok) => ok && navigate('/applications'))}>
                Disconnect
              </Button>
            )}
          </>
        }
      >
        {demo
          ? 'A small shop with made-up customers. It contains one deliberate weakness, and it is never modified.'
          : `${application.repository?.full_name}, branch ${application.branch}${application.repository?.subfolder ? `, folder ${application.repository.subfolder}` : ''}. Last analysed: ${moment(application.last_analyzed_at)}.`}
      </PageHead>
      {failure && <Problem>{failure}</Problem>}
      {workflow?.error && <Problem>{workflow.error}</Problem>}
      {['INTERRUPTED', 'FAILED'].includes(workflow?.status) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-line bg-raised px-4 py-2.5">
          <p>This run did not finish. It can continue from its last completed stage.</p>
          <Button kind="primary" busy={busy === `/workflows/${workflow.id}/resume`} onClick={() => void run(`/workflows/${workflow.id}/resume`)}>
            Resume
          </Button>
        </div>
      )}
      {application.generatable === false && <Note>The source was analysed, but no decoy can be generated: {blueprint.data?.content.missing.join('. ')}.</Note>}
      {demo && <Sample />}
      <Controls application={application} workflow={workflow} />
      {investigation && <Result id={investigation} />}
      <div id="blueprint" />
      <Resource of={blueprint} empty={<Panel title="Application blueprint"><Empty>The blueprint appears here after the first analysis.</Empty></Panel>}>
        {(b) => <Blueprint blueprint={b} />}
      </Resource>
      {workflow && (
        <Panel title="Workflow timeline" aside={<Status value={workflow.status} />} flush>
          <Timeline steps={workflow.timeline} />
        </Panel>
      )}
    </>
  );
}

function Result({ id }) {
  const { data } = useLive(`/investigations/${id}`);
  if (!data) return null;
  const { vulnerability: v, remediation: r } = data;
  return (
    <Panel title="Result" aside={<LinkButton to={`/investigations/${id}`}>Open the investigation</LinkButton>}>
      <Facts
        items={[
          ['Verdict', <Status key="s" value={data.status} />],
          v && ['Weakness', `${v.name} (${v.cwe})`],
          v && ['Severity', <Severity key="v" value={v.severity} />],
          v && ['Where', <Mono key="w">{`${v.file}:${v.line}`}</Mono>],
          data.audit && ['Why', data.audit.root_cause],
          r && ['Patch', <Status key="r" value={r.decision ?? r.status} />],
        ]}
      />
    </Panel>
  );
}
