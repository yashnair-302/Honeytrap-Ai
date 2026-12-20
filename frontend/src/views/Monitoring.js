import { useState } from 'react';
import { Button, clock, Empty, Facts, FIELD, LinkButton, Mono, moment, PageHead, Panel, plural, Problem, Resource, Select, Severity, Status, TextLink, words } from '../components/ui.js';
import { useAction, useLive } from '../lib/live.js';

const SCENARIOS = {
  customer: ['Shop like a customer', 'Signs in and looks at products and its own orders. Nothing here is an attack'],
  idor: ['Open another account’s order', 'Signs in as one synthetic customer and requests the other’s order'],
  change: ['Change another account’s order', 'Sends a new delivery address for somebody else’s order'],
  injection: ['Inject SQL into the search', 'Sends a typical SQL injection probe to the product search'],
  report: ['Open the customer report', 'A customer asks for the list of every customer'],
  traversal: ['Read a file outside its folder', 'Asks for a guide with “..” in its name'],
  profile: ['Open another account’s profile', 'The decoy allows it. The original does not, so the audit should clear it'],
  enumeration: ['Guess many order numbers', 'Tries five identifiers in a row'],
  denials: ['Guess a password', 'Four wrong passwords for one account'],
  admin: ['Look for administration pages', 'A customer asks for administrator functions that are protected'],
};

function Simulator({ twin }) {
  const { run, busy, error } = useAction();
  const [last, setLast] = useState(null);
  const play = async (scenario) => {
    const result = await run(`/twins/${twin.id}/attack`, { scenario });
    if (result) setLast(result);
  };
  return (
    <Panel title="Visitor simulator" aside={<span className="text-dim">Reaches only our own decoy, with synthetic accounts</span>}>
      {error && (
        <div className="mb-4">
          <Problem>{error}</Problem>
        </div>
      )}
      <ul className="grid gap-px overflow-hidden rounded-md border border-line bg-line md:grid-cols-2 xl:grid-cols-3">
        {Object.entries(SCENARIOS).map(([key, [name, about]]) => (
          <li key={key} className="flex items-center justify-between gap-4 bg-panel p-4">
            <div>
              <p className="font-medium">{name}</p>
              <p className="text-[0.8125rem] text-dim">{about}</p>
            </div>
            <Button busy={busy === `/twins/${twin.id}/attack` && last?.scenario === key} disabled={busy !== null} onClick={() => void play(key)}>
              Run
            </Button>
          </li>
        ))}
        <li aria-hidden className="hidden bg-panel xl:col-span-2 xl:block" />
      </ul>
      {last && (
        <p className="mt-4 text-dim" role="status">
          Sent {plural(last.requests.length, 'request')}: <Mono>{last.requests.map((r) => `${r.path} (${r.status})`).join(', ')}</Mono>
        </p>
      )}
    </Panel>
  );
}

const JUDGED = { ATTACKER: ['bad', 'Attacker'], CUSTOMER: ['good', 'Customer'], UNCLEAR: ['dim', 'Not clear yet'] };
export const Judged = ({ value }) => <Status tone={JUDGED[value]?.[0]} label={JUDGED[value]?.[1] ?? 'Unknown'} value={value} />;

/** Who the agents take each visitor for, why, and two buttons to teach them better. */
function Visitors() {
  const visitors = useLive('/visitors');
  const { data: lessons } = useLive('/visitors/lessons');
  const { run, busy, error } = useAction();
  return (
    <Panel title="Visitors" aside={<span className="text-dim">Judged by everything a visitor did, not by one request</span>} flush>
      {error && (
        <div className="p-5">
          <Problem>{error}</Problem>
        </div>
      )}
      <Resource of={visitors} empty={<Empty>Nobody has visited a decoy yet.</Empty>}>
        {(rows) => (
          <div className="max-h-[34rem] overflow-auto">
            <table className="data">
              <thead>
                <tr>
                  <th>Visitor</th>
                  <th>Judgement</th>
                  <th>Why</th>
                  <th>Requests</th>
                  <th>Who was it really?</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((v) => (
                  <tr key={v.id}>
                    <td>
                      {v.key.startsWith('ip:') ? `${v.key.slice(3)}, not signed in` : v.key}
                      {v.simulated && <span className="block text-[0.8125rem] text-dim">Simulated</span>}
                    </td>
                    <td className="whitespace-nowrap">
                      <Judged value={v.verdict} />
                      <span className="mt-1 block text-[0.8125rem] text-dim">{v.answer ? `Said by ${v.answered_by}` : `${Math.round(v.score * 100)}% likely an attacker`}</span>
                    </td>
                    <td className="max-w-[46ch]">{Object.values(v.signs).slice(0, 3).join('. ') || <span className="text-dim">Too little was seen</span>}</td>
                    <td className="tabular-nums">{v.requests}</td>
                    <td>
                      <div className="flex flex-wrap gap-2">
                        {['CUSTOMER', 'ATTACKER'].map((answer) => (
                          <Button key={answer} kind={v.answer === answer ? 'primary' : 'quiet'} aria-pressed={v.answer === answer} disabled={busy !== null} onClick={() => void run(`/visitors/${v.id}/answer`, { answer: v.answer === answer ? null : answer })}>
                            {JUDGED[answer][1]}
                          </Button>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Resource>
      {lessons && (
        <div className="border-t border-line px-5 py-4 text-dim">
          {lessons.answers ? (
            <>
              <p>
                Learned from {plural(lessons.answers, 'answer')}. {lessons.changes.length ? 'What changed most:' : 'They agree with what the agents thought already.'}
              </p>
              <ul className="mt-2 grid list-disc gap-1 pl-5">
                {lessons.changes.slice(0, 5).map((c) => (
                  <li key={c.sign}>
                    “{c.about}” {c.effect} ({c.before.toFixed(1)} → {c.now.toFixed(1)})
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <p>Say who a visitor really was and the agents learn from it. Clear attacks keep counting as attacks, whatever is answered.</p>
          )}
        </div>
      )}
    </Panel>
  );
}

function Event({ event, onClose }) {
  return (
    <Panel title={`${event.method} ${event.path}`} aside={<Button onClick={onClose}>Close</Button>}>
      <div className="grid gap-8 lg:grid-cols-2">
        <Facts
          items={[
            ['Event', <Mono key="e">{event.id}</Mono>],
            ['Time', moment(event.created_at)],
            ['Type', words(event.event_type)],
            ['Severity', <Severity key="s" value={event.severity} />],
            ['Answer', `HTTP ${event.http_status}`],
            ['Investigation', event.investigation_id && <TextLink to={`/investigations/${event.investigation_id}`}>Open</TextLink>],
          ]}
        />
        <Facts
          items={[
            ['Synthetic account', event.actor],
            ['Requested record', event.target_resource],
            ['Owner of the record', event.expected_owner],
            ['From', event.source_ip],
            ['Client', event.user_agent || null],
            ['Rules', event.indicators.map((i) => words(i.template)).join(', ') || null],
            ['Behaviour', event.behaviour?.signs?.join('. ') || 'Nothing unusual'],
          ]}
        />
      </div>
    </Panel>
  );
}

export default function Monitoring() {
  const events = useLive('/events?limit=300');
  const { data: investigations } = useLive('/investigations');
  const { data: honeypots } = useLive('/honeypots');
  const [activity, setActivity] = useState('suspicious');
  const [severity, setSeverity] = useState('any');
  const [search, setSearch] = useState('');
  const [chosen, setChosen] = useState(null);
  const live = honeypots?.find((h) => h.status === 'LIVE');
  const matches = (e) =>
    (activity === 'all' || e.classification === 'SUSPICIOUS') &&
    (severity === 'any' || e.severity === severity) &&
    (!search || `${e.method} ${e.path} ${e.actor} ${e.event_type} ${e.target_resource}`.toLowerCase().includes(search.toLowerCase()));
  const shown = events.data?.filter(matches) ?? [];

  return (
    <>
      <PageHead title="Honeypot monitoring">
        {live ? `The decoy of ${live.application_name} is live. New requests appear here immediately.` : 'No decoy is live right now. Earlier activity stays available.'}
      </PageHead>
      {live ? <Simulator twin={live} /> : null}
      <Visitors />
      {chosen && <Event event={chosen} onClose={() => setChosen(null)} />}
      <Panel
        title="Requests"
        aside={
          <div className="flex flex-wrap items-center gap-3">
            <input className={`${FIELD} w-52`} type="search" aria-label="Search requests" placeholder="Search" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Select label="Activity" value={activity} onChange={setActivity} options={[{ value: 'suspicious', label: 'Suspicious' }, { value: 'all', label: 'All' }]} />
            <Select label="Severity" value={severity} onChange={setSeverity} options={[{ value: 'any', label: 'Any' }, 'HIGH', 'MEDIUM', 'LOW'].map((s) => (typeof s === 'string' ? { value: s, label: words(s) } : s))} />
          </div>
        }
        flush
      >
        <Resource of={events} empty={<Empty action={!live && <LinkButton to="/twins">Digital twins</LinkButton>}>Nobody has visited a decoy yet.</Empty>}>
          {() =>
            shown.length ? (
              <div className="max-h-[34rem] overflow-auto">
                <table className="data">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Request</th>
                      <th>Answer</th>
                      <th>Synthetic account</th>
                      <th>Record and owner</th>
                      <th>Activity</th>
                      <th>Severity</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((e) => (
                      <tr key={e.id}>
                        <td className="tabular-nums">{clock(e.created_at)}</td>
                        <td>
                          <button type="button" className="text-left underline decoration-line underline-offset-4 hover:text-honey" onClick={() => setChosen(e)}>
                            <Mono>{`${e.method} ${e.path}`}</Mono>
                          </button>
                        </td>
                        <td className="tabular-nums">{e.http_status}</td>
                        <td>{e.actor ?? <span className="text-dim">Not signed in</span>}</td>
                        <td>{e.target_resource ? `${e.target_resource}${e.expected_owner ? `, owned by ${e.expected_owner}` : ''}` : <span className="text-dim">None</span>}</td>
                        <td>{words(e.event_type)}</td>
                        <td>{e.severity === 'NONE' ? <span className="text-dim">None</span> : <Severity value={e.severity} />}</td>
                        <td>{e.investigation_id ? <TextLink to={`/investigations/${e.investigation_id}`}>{words(e.status)}</TextLink> : <span className="text-dim">{words(e.status)}</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No requests match these filters.</Empty>
            )
          }
        </Resource>
      </Panel>
      <Panel title="Investigations" flush>
        {investigations?.length ? (
          <table className="data">
            <thead>
              <tr>
                <th>Started</th>
                <th>Suspicion</th>
                <th>Endpoint</th>
                <th>Events</th>
                <th>Confidence</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {investigations.map((i) => (
                <tr key={i.id}>
                  <td className="whitespace-nowrap">{moment(i.created_at)}</td>
                  <td>
                    <TextLink to={`/investigations/${i.id}`}>{i.category === i.category.toUpperCase() ? words(i.category) : i.category}</TextLink>
                  </td>
                  <td>{i.endpoint ? <Mono>{i.endpoint}</Mono> : <span className="text-dim">None</span>}</td>
                  <td className="tabular-nums">{i.event_count}</td>
                  <td className="tabular-nums">{Math.round(i.confidence * 100)}%</td>
                  <td>
                    <Status value={i.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty>Suspicious activity opens an investigation. Only what the audit confirms in the original source counts as a vulnerability.</Empty>
        )}
      </Panel>
    </>
  );
}
