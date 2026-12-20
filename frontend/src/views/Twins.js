import { ExternalLink } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { Button, clock, Empty, Facts, FIELD, LinkButton, moment, Mono, Outcome, PageHead, Panel, plural, Problem, Resource, Severity, Status, Tabs, words } from '../components/ui.js';
import { text } from '../lib/api.js';
import { useAction, useLive } from '../lib/live.js';

function Preview({ label, url, path, note }) {
  return (
    <figure className="min-w-0">
      <figcaption className="mb-2 flex items-baseline justify-between gap-3">
        <span className="font-semibold">{label}</span>
        <span className="truncate text-[0.8125rem] text-dim">{note}</span>
      </figcaption>
      <div className="relative aspect-[16/11] overflow-hidden rounded-md border border-line bg-raised">
        {url ? (
          <iframe key={url + path} title={label} src={url + path} className="absolute top-0 left-0 h-[200%] w-[200%] origin-top-left scale-50 border-0 bg-white" />
        ) : (
          <div className="grid h-full place-items-center px-6 text-center text-dim">Not running</div>
        )}
      </div>
    </figure>
  );
}

function Compare({ twin }) {
  const { data: sample } = useLive('/sample');
  const [path, setPath] = useState('/');
  const pages = twin.pages.map((p) => p.path).filter((p) => !p.includes(':') && p !== '*');
  const demo = sample && sample.name === twin.application_name;
  return (
    <Panel
      title={demo ? 'Original and twin' : 'The decoy'}
      aside={
        <select className={FIELD} aria-label="Page to show" value={path} onChange={(e) => setPath(e.target.value)}>
          {pages.map((p) => (
            <option key={p}>{p}</option>
          ))}
        </select>
      }
    >
      <div className={`grid gap-6 ${demo ? 'lg:grid-cols-2' : ''}`}>
        {demo && <Preview label="Original" url={sample.running ? sample.url : null} path={path} note="Real application, with its own data" />}
        <Preview label="Generated twin" url={twin.status === 'LIVE' ? twin.url : null} path={path} note="Generated pages, synthetic data" />
      </div>
    </Panel>
  );
}

function Files({ id, files }) {
  const [name, setName] = useState(files.includes('routes.js') ? 'routes.js' : files[0]);
  const [content, setContent] = useState('');
  useEffect(() => {
    let active = true;
    void text(`/twins/${id}/files/${name}`).then((t) => active && setContent(t));
    return () => {
      active = false;
    };
  }, [id, name]);
  let shown = content;
  if (name.endsWith('.json')) {
    try {
      shown = JSON.stringify(JSON.parse(content), null, 2);
    } catch {
      /* Still loading, or not complete JSON: show it as it is. */
    }
  }
  return (
    <div className="grid lg:grid-cols-[16rem_minmax(0,1fr)]">
      <ul className="max-h-[32rem] overflow-y-auto border-b border-line p-2 lg:border-r lg:border-b-0">
        {files.map((f) => (
          <li key={f}>
            <button type="button" onClick={() => setName(f)} className={`w-full rounded px-3 py-1 text-left font-mono text-[0.8125rem] break-all ${f === name ? 'bg-raised text-ink' : 'text-dim hover:text-ink'}`}>
              {f}
            </button>
          </li>
        ))}
      </ul>
      <pre className="max-h-[32rem] overflow-auto p-5 font-mono text-[0.8125rem] leading-6">{shown.slice(0, 60_000)}</pre>
    </div>
  );
}

const KINDS = {
  input: 'Accept only what ordinary visitors send',
  owner: 'Answer a record only for its owner',
  role: 'Administrators only',
  rate: 'Slow down a visitor who keeps being refused',
};

function ShieldRule({ rule, id, run, busy, active }) {
  const [shown, setShown] = useState(false);
  const proof = rule.proof;
  const key = `/honeypots/${id}/shield/${rule.id}/decision`;
  return (
    <li className="grid gap-2 border-b border-line p-5 last:border-b-0">
      <div className="flex flex-wrap items-baseline justify-between gap-3">
        <div className="min-w-0">
          <span className="font-semibold">{KINDS[rule.kind] ?? rule.kind}</span> <Mono>{`${rule.methods?.join(', ') ?? 'Any'} ${rule.template}`}</Mono>
          <span className="block text-dim">{rule.why}</span>
        </div>
        <div className="flex gap-2">
          {rule.exports?.awsWaf && (
            <Button kind="quiet" onClick={() => setShown(!shown)}>
              {shown ? 'Hide' : 'AWS WAF rule'}
            </Button>
          )}
          {active ? (
            <Button busy={busy === key} disabled={busy !== null} onClick={() => void run(key, { approve: false })}>
              Switch off
            </Button>
          ) : (
            <Button kind="primary" busy={busy === key} disabled={busy !== null || !proof.passed} onClick={() => void run(key, { approve: true })}>
              Approve
            </Button>
          )}
        </div>
      </div>
      {rule.kind === 'input' && (
        <p className="text-[0.8125rem] text-dim">
          {rule.fields.map((f) => `${f.field}: ${f.learned ? `learned from ${plural(f.seen, 'ordinary request')}, at most ${f.limit} characters` : 'no ordinary visitor used it yet, so a narrow default applies'}`).join('; ')}
        </p>
      )}
      <ul className="grid gap-1">
        <Outcome passed={proof.attacks > 0 && proof.attacksStopped === proof.attacks}>{`Stops ${proof.attacksStopped} of ${plural(proof.attacks, 'attack request')} the decoy saw`}</Outcome>
        {proof.variants > 0 && <Outcome passed={proof.variantsStopped === proof.variants}>{`Stops ${proof.variantsStopped} of ${proof.variants} other spellings of them`}</Outcome>}
        <Outcome passed={proof.ordinaryStopped === 0}>
          {proof.ordinaryStopped === 0 ? `Lets all ${plural(proof.ordinary, 'recorded ordinary request')} through` : `Would stop ${proof.ordinaryStopped} ordinary requests, such as ${proof.wronged.join(', ')}`}
        </Outcome>
      </ul>
      {!proof.passed && !active && <span className="text-[0.8125rem] text-dim">It did not pass its proof, so it cannot be switched on. The finding stays with the investigation.</span>}
      {shown && <pre className="max-h-64 overflow-auto rounded-md bg-raised p-3 font-mono text-[0.75rem]">{JSON.stringify(rule.exports.awsWaf, null, 2)}</pre>}
      {shown && rule.exports.note && <span className="text-[0.8125rem] text-dim">{rule.exports.note}</span>}
    </li>
  );
}

function Shield({ id, live }) {
  const { data: shield } = useLive(live ? `/honeypots/${id}/shield` : null);
  const { run, busy, error } = useAction();
  if (!live || !shield) return null;
  if (!shield.available) return null;
  const rules = [...shield.active.map((r) => ({ r, active: true })), ...shield.proposed.map((r) => ({ r, active: false }))];
  return (
    <Panel title="Shield" aside={<span className="text-dim">{`${plural(shield.active.length, 'rule')} on, ${shield.proposed.length} proposed`}</span>} flush>
      <p className="px-5 pt-5 text-dim">
        A patch that works whatever the application is built with: rules in front of it, written from the attacks the decoy saw and from what its ordinary visitors send. A rule is offered only when it stops the attack and every other spelling of it, and lets every recorded ordinary request through.
      </p>
      {error && (
        <div className="px-5 pt-3">
          <Problem>{error}</Problem>
        </div>
      )}
      {rules.length ? (
        <ul>
          {rules.map(({ r, active }) => (
            <ShieldRule key={r.id} rule={r} id={id} run={run} busy={busy} active={active} />
          ))}
        </ul>
      ) : (
        <Empty>No attack has needed a rule yet.</Empty>
      )}
    </Panel>
  );
}

function Detail({ id }) {
  const resource = useLive(`/twins/${id}`);
  const { data: health } = useLive(`/twins/${id}/status`);
  const { run, busy, error } = useAction();
  return (
    <Resource of={resource} empty="This decoy no longer exists.">
      {(twin) => {
        const act = (name) => () => void run(`/twins/${id}/${name}`);
        const is = (name) => busy === `/twins/${id}/${name}`;
        const live = twin.status === 'LIVE';
        const latest = twin.deployments[0];
        const validated = twin.validation?.passed;
        return (
          <>
            <Panel
              title={`Decoy of ${twin.application_name}`}
              aside={
                <div className="flex flex-wrap items-center gap-2">
                  {live && (
                    <LinkButton href={twin.url} target="_blank" rel="noreferrer">
                      <ExternalLink size={15} aria-hidden />
                      Open decoy
                    </LinkButton>
                  )}
                  <Button kind={twin.status === 'GENERATED' ? 'primary' : 'quiet'} busy={is('validate')} disabled={busy !== null || live || twin.status === 'FAILED'} onClick={act('validate')}>
                    Validate
                  </Button>
                  <Button kind={twin.status === 'VALIDATED' ? 'primary' : 'quiet'} busy={is('deploy')} disabled={busy !== null || live || !validated} onClick={act('deploy')}>
                    Deploy
                  </Button>
                  <Button busy={is('restart')} disabled={busy !== null || !live} onClick={act('restart')}>
                    Restart
                  </Button>
                  <Button busy={is('stop')} disabled={busy !== null || !live} onClick={act('stop')}>
                    Stop
                  </Button>
                </div>
              }
            >
              {error && (
                <div className="mb-5">
                  <Problem>{error}</Problem>
                </div>
              )}
              <div className="grid gap-8 lg:grid-cols-2">
                <Facts
                  items={[
                    ['Status', <Status key="s" value={twin.status} />],
                    ['Health', !health?.running ? 'Not running' : health.responding ? `Answering in ${health.milliseconds} ms` : 'Running but not answering'],
                    ['Address', twin.url && <Mono>{twin.url}</Mono>],
                    ['Created', moment(twin.created_at)],
                  ]}
                />
                <Facts
                  items={[
                    ['Runs in', latest?.runtime],
                    ['Image', latest?.image && <Mono>{latest.image}</Mono>],
                    ['Strategy', words(twin.strategy.replaceAll('-', '_'))],
                    ['Contents', `${plural(twin.counts.pages, 'page')}, ${plural(twin.counts.endpoints, 'endpoint')}, ${plural(twin.counts.rules, 'rule')}`],
                  ]}
                />
              </div>
            </Panel>
            <Shield id={id} live={live} />
            <Compare twin={twin} />
            <Panel flush>
              <Tabs tabs={['Validation', 'Routes and APIs', 'Synthetic data', 'Monitoring rules', 'Generated files', 'Deployments']}>
                {(tab) => (
                  <>
                    {tab === 'Validation' &&
                      (twin.validation ? (
                        <ul className="grid gap-1 p-5">
                          {twin.validation.checks.map((c) => (
                            <Outcome key={c.name} passed={c.passed}>
                              {c.name}
                              <span className="block text-dim">{c.detail}</span>
                            </Outcome>
                          ))}
                        </ul>
                      ) : (
                        <Empty>Validation has not run yet.</Empty>
                      ))}
                    {tab === 'Routes and APIs' && (
                      <div className="grid gap-8 p-5 md:grid-cols-2">
                        <div>
                          <h3 className="mb-2 font-semibold">Pages</h3>
                          <ul className="grid gap-1">
                            {twin.pages.map((p) => (
                              <li key={p.path}>
                                <Mono>{p.path}</Mono> <span className="text-dim">{p.component}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <h3 className="mb-2 font-semibold">API endpoints</h3>
                          <ul className="grid gap-1">
                            {twin.endpoints.map((e) => (
                              <li key={e}>
                                <Mono>{e}</Mono>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    )}
                    {tab === 'Synthetic data' && (
                      <div className="grid lg:grid-cols-2">
                        <table className="data">
                          <thead>
                            <tr>
                              <th>Entity</th>
                              <th>Records</th>
                            </tr>
                          </thead>
                          <tbody>
                            {twin.entities.map((e) => (
                              <tr key={e.id}>
                                <td>{e.entity}</td>
                                <td className="tabular-nums">{e.rows}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        <table className="data">
                          <thead>
                            <tr>
                              <th>Decoy account</th>
                              <th>Password</th>
                              <th>Role</th>
                            </tr>
                          </thead>
                          <tbody>
                            {twin.accounts.map((a) => (
                              <tr key={a.id}>
                                <td>
                                  <Mono>{a.identity}</Mono>
                                </td>
                                <td>
                                  <Mono>{a.password}</Mono>
                                </td>
                                <td>{words(a.role)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {tab === 'Monitoring rules' && (
                      <table className="data">
                        <thead>
                          <tr>
                            <th>Rule</th>
                            <th>Severity</th>
                            <th>Watches</th>
                          </tr>
                        </thead>
                        <tbody>
                          {twin.rules.map((r) => (
                            <tr key={r.id}>
                              <td>
                                {r.description}
                                {r.threshold && <span className="block text-dim">Alerts at {r.threshold} in {r.windowSeconds} seconds</span>}
                              </td>
                              <td>
                                <Severity value={r.severity} />
                              </td>
                              <td>
                                <Mono>{[...(r.endpoints ?? []), ...(r.prefixes ?? r.paths ?? [])].join(', ') || 'Every request'}</Mono>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                    {tab === 'Generated files' && <Files id={id} files={twin.files} />}
                    {tab === 'Deployments' &&
                      (twin.deployments.length ? (
                        <ul className="grid gap-5 p-5">
                          {twin.deployments.map((d) => (
                            <li key={d.id}>
                              <p className="flex flex-wrap items-center gap-3 font-medium">
                                {d.purpose === 'LIVE' ? 'Live deployment' : 'Validation run'} <Status value={d.status} tone={d.status === 'RUNNING' ? 'good' : undefined} />
                              </p>
                              <ul className="mt-1 text-dim">
                                {d.log.map((l) => (
                                  <li key={l.at + l.message}>
                                    <span className="tabular-nums">{clock(l.at)}</span> {l.message}
                                  </li>
                                ))}
                              </ul>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <Empty>This decoy has not been started yet.</Empty>
                      ))}
                  </>
                )}
              </Tabs>
            </Panel>
          </>
        );
      }}
    </Resource>
  );
}

export default function Twins() {
  const { id } = useParams();
  const navigate = useNavigate();
  const list = useLive('/twins');
  const chosen = id ?? list.data?.[0]?.id;
  return (
    <>
      <PageHead
        title="Digital twins"
        actions={
          list.data?.length > 0 && (
            <select className={FIELD} aria-label="Decoy" value={chosen} onChange={(e) => navigate(`/twins/${e.target.value}`)}>
              {list.data.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.application_name}, {moment(t.created_at)} ({words(t.status).toLowerCase()})
                </option>
              ))}
            </select>
          )
        }
      >
        Working decoys, generated from an application’s blueprint alone. They hold synthetic records and have no way to reach the original.
      </PageHead>
      <Resource
        of={list}
        empty={
          <Panel>
            <Empty action={<LinkButton to="/applications">Choose an application</LinkButton>}>No decoy has been generated yet. Analyse an application first, then generate its twin.</Empty>
          </Panel>
        }
      >
        {() => <Detail id={chosen} />}
      </Resource>
    </>
  );
}
